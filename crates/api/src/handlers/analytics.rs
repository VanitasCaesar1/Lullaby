//! Console analytics: time series counted in the database over a date range.
//!
//! Routes (admin only, `GET`):
//! - `/admin/analytics/signups`: new accounts per day.
//! - `/admin/analytics/active-users`: accounts that signed in, per day or month
//!   (`granularity=day|month`), and today's and the last 30 days' actives.
//! - `/admin/analytics/sign-ins`: successful and failed sign-ins per day, per method.
//! - `/admin/analytics/mfa`: MFA and passkey adoption over time, and today's totals.
//!
//! Every route takes `from` and `to` (`YYYY-MM-DD`, UTC, both inclusive). `to` defaults to today
//! and `from` to 29 days earlier. A range may span at most [`MAX_DAYS`] days (24 months for
//! monthly buckets), so every query is bounded. The queries and what each number means are in
//! `lullaby_storage::analytics`.

use axum::{
    extract::{Query, State},
    Extension, Json,
};
use chrono::{Datelike, Duration, NaiveDate, Utc};
use lullaby_storage::analytics::{month_start, next_month, Bucket, Granularity};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    error::{ApiError, ErrorCode},
    AppState,
};

/// Longest range of daily buckets: a year and a day (a leap year, both ends inclusive).
pub const MAX_DAYS: i64 = 366;
/// Longest range of monthly buckets.
pub const MAX_MONTHS: i64 = 24;
const DEFAULT_DAYS: i64 = 30;

#[derive(Debug, Deserialize)]
pub struct RangeQuery {
    /// First day, `YYYY-MM-DD` (UTC). Default: 29 days before `to`.
    pub from: Option<String>,
    /// Last day, inclusive. Default: today.
    pub to: Option<String>,
    /// `day` (default) or `month`; `active-users` only.
    pub granularity: Option<String>,
}

fn bad_range(message: &'static str) -> ApiError {
    ApiError::from_code(ErrorCode::InvalidRange, message)
}

fn parse_day(value: &str) -> Result<NaiveDate, ApiError> {
    NaiveDate::parse_from_str(value.trim(), "%Y-%m-%d")
        .map_err(|_| bad_range("Dates are written YYYY-MM-DD"))
}

/// The inclusive range of `query`, at most `max_days` days long.
fn parse_range(
    query: &RangeQuery,
    today: NaiveDate,
    max_days: i64,
) -> Result<(NaiveDate, NaiveDate), ApiError> {
    fn non_empty(v: &Option<String>) -> Option<&str> {
        v.as_deref().filter(|s| !s.trim().is_empty())
    }
    let to = match non_empty(&query.to) {
        Some(v) => parse_day(v)?,
        None => today,
    };
    let from = match non_empty(&query.from) {
        Some(v) => parse_day(v)?,
        None => to - Duration::days(DEFAULT_DAYS - 1),
    };
    if from > to {
        return Err(bad_range("from is after to"));
    }
    if (to - from).num_days() + 1 > max_days {
        return Err(bad_range("The range is too long"));
    }
    Ok((from, to))
}

fn granularity(query: &RangeQuery) -> Result<Granularity, ApiError> {
    match query
        .granularity
        .as_deref()
        .map(str::trim)
        .filter(|g| !g.is_empty())
    {
        None | Some("day") => Ok(Granularity::Day),
        Some("month") => Ok(Granularity::Month),
        Some(_) => Err(ApiError::from_code(
            ErrorCode::InvalidGranularity,
            "granularity is day or month",
        )),
    }
}

/// Whole months between `from` and `to`, counting both ends' months.
fn months_spanned(from: NaiveDate, to: NaiveDate) -> i64 {
    i64::from(to.year() - from.year()) * 12 + i64::from(to.month()) - i64::from(from.month()) + 1
}

#[derive(Debug, Serialize)]
pub struct CountPoint {
    pub date: String,
    pub count: i64,
}

fn points(buckets: &[Bucket]) -> Vec<CountPoint> {
    buckets
        .iter()
        .map(|b| CountPoint {
            date: b.date.to_string(),
            count: b.count,
        })
        .collect()
}

/// Percent with one decimal; 0 when there is no one.
fn percent(part: i64, whole: i64) -> f64 {
    if whole <= 0 {
        return 0.0;
    }
    ((part as f64 / whole as f64) * 1000.0).round() / 10.0
}

// ── Sign-ups ──────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct SignupsResponse {
    pub from: String,
    pub to: String,
    pub total: i64,
    pub series: Vec<CountPoint>,
}

/// GET /admin/analytics/signups
pub async fn signups(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<RangeQuery>,
) -> Result<Json<SignupsResponse>, ApiError> {
    let (from, to) = parse_range(&query, Utc::now().date_naive(), MAX_DAYS)?;
    let buckets = state.storage.analytics().signups(from, to).await?;
    Ok(Json(SignupsResponse {
        from: from.to_string(),
        to: to.to_string(),
        total: buckets.iter().map(|b| b.count).sum(),
        series: points(&buckets),
    }))
}

// ── Active users ──────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct ActiveNow {
    /// Accounts that signed in since 00:00 UTC today.
    pub dau: i64,
    /// Accounts that signed in during the last 30 days.
    pub mau: i64,
}

#[derive(Debug, Serialize)]
pub struct ActiveUsersResponse {
    pub from: String,
    pub to: String,
    pub granularity: &'static str,
    pub series: Vec<CountPoint>,
    pub latest: ActiveNow,
}

/// GET /admin/analytics/active-users
///
/// A month bucket covers its whole calendar month, so `from` and `to` of a monthly request are
/// widened to the first and last day of their months, and the answer says so.
pub async fn active_users(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<RangeQuery>,
) -> Result<Json<ActiveUsersResponse>, ApiError> {
    let now = Utc::now();
    let granularity = granularity(&query)?;
    let (mut from, mut to) = parse_range(
        &query,
        now.date_naive(),
        match granularity {
            Granularity::Day => MAX_DAYS,
            // Checked in months below; the day cap only keeps the parse bounded.
            Granularity::Month => MAX_MONTHS * 31,
        },
    )?;
    if granularity == Granularity::Month {
        if months_spanned(from, to) > MAX_MONTHS {
            return Err(bad_range("The range is too long"));
        }
        from = month_start(from);
        to = next_month(to) - Duration::days(1);
    }
    let analytics = state.storage.analytics();
    let buckets = analytics.active_users(from, to, granularity).await?;
    let dau = analytics
        .active_since(
            now.date_naive()
                .and_hms_opt(0, 0, 0)
                .map(|t| t.and_utc())
                .unwrap_or(now),
        )
        .await?;
    let mau = analytics.active_since(now - Duration::days(30)).await?;
    Ok(Json(ActiveUsersResponse {
        from: from.to_string(),
        to: to.to_string(),
        granularity: match granularity {
            Granularity::Day => "day",
            Granularity::Month => "month",
        },
        series: points(&buckets),
        latest: ActiveNow { dau, mau },
    }))
}

// ── Sign-ins ──────────────────────────────────────────────────────────────────

#[derive(Debug, Serialize, Default, Clone, Copy)]
pub struct Outcome {
    pub success: i64,
    pub failure: i64,
}

#[derive(Debug, Serialize)]
pub struct DayOutcome {
    pub date: String,
    pub success: i64,
    pub failure: i64,
}

#[derive(Debug, Serialize)]
pub struct MethodOutcome {
    pub method: String,
    pub success: i64,
    pub failure: i64,
}

#[derive(Debug, Serialize)]
pub struct DayMethodOutcome {
    pub date: String,
    pub method: String,
    pub success: i64,
    pub failure: i64,
}

#[derive(Debug, Serialize)]
pub struct SignInsResponse {
    pub from: String,
    pub to: String,
    pub totals: Outcome,
    /// Every day of the range, zero where nothing happened.
    pub days: Vec<DayOutcome>,
    /// The range's totals per method, most sign-ins first.
    pub methods: Vec<MethodOutcome>,
    /// Per day and method; only days and methods with a sign-in.
    pub rows: Vec<DayMethodOutcome>,
}

/// GET /admin/analytics/sign-ins
pub async fn sign_ins(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<RangeQuery>,
) -> Result<Json<SignInsResponse>, ApiError> {
    let (from, to) = parse_range(&query, Utc::now().date_naive(), MAX_DAYS)?;
    let rows = state.storage.analytics().sign_ins(from, to).await?;

    let mut totals = Outcome::default();
    let mut per_day = std::collections::BTreeMap::<NaiveDate, Outcome>::new();
    let mut per_method = std::collections::BTreeMap::<String, Outcome>::new();
    for r in &rows {
        totals.success += r.success;
        totals.failure += r.failure;
        let day = per_day.entry(r.date).or_default();
        day.success += r.success;
        day.failure += r.failure;
        let method = per_method.entry(r.method.clone()).or_default();
        method.success += r.success;
        method.failure += r.failure;
    }
    let days = std::iter::successors(Some(from), |d| {
        let next = *d + Duration::days(1);
        (next <= to).then_some(next)
    })
    .map(|d| {
        let o = per_day.get(&d).copied().unwrap_or_default();
        DayOutcome {
            date: d.to_string(),
            success: o.success,
            failure: o.failure,
        }
    })
    .collect();
    let mut methods: Vec<MethodOutcome> = per_method
        .into_iter()
        .map(|(method, o)| MethodOutcome {
            method,
            success: o.success,
            failure: o.failure,
        })
        .collect();
    methods.sort_by(|a, b| {
        (b.success + b.failure)
            .cmp(&(a.success + a.failure))
            .then_with(|| a.method.cmp(&b.method))
    });
    Ok(Json(SignInsResponse {
        from: from.to_string(),
        to: to.to_string(),
        totals,
        days,
        methods,
        rows: rows
            .into_iter()
            .map(|r| DayMethodOutcome {
                date: r.date.to_string(),
                method: r.method,
                success: r.success,
                failure: r.failure,
            })
            .collect(),
    }))
}

// ── MFA adoption ──────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
pub struct MfaCurrent {
    pub users: usize,
    pub with_mfa: usize,
    pub with_totp: usize,
    pub with_passkey: usize,
    /// Percent of accounts with a TOTP app or a passkey.
    pub adoption_rate: f64,
}

#[derive(Debug, Serialize)]
pub struct MfaPoint {
    pub date: String,
    /// Accounts whose first factor was enrolled this day.
    pub new_with_mfa: i64,
    pub new_totp: i64,
    pub new_passkey: i64,
    /// Running totals at the end of the day.
    pub users: i64,
    pub with_mfa: i64,
    pub with_totp: i64,
    pub with_passkey: i64,
    pub adoption_rate: f64,
}

#[derive(Debug, Serialize)]
pub struct MfaResponse {
    pub from: String,
    pub to: String,
    pub current: MfaCurrent,
    pub series: Vec<MfaPoint>,
}

/// GET /admin/analytics/mfa
pub async fn mfa_adoption(
    State(state): State<AppState>,
    Extension(_admin): Extension<Uuid>,
    Query(query): Query<RangeQuery>,
) -> Result<Json<MfaResponse>, ApiError> {
    let (from, to) = parse_range(&query, Utc::now().date_naive(), MAX_DAYS)?;
    let analytics = state.storage.analytics();
    let opening = analytics.mfa_opening(from).await?;
    let new_users = analytics.signups(from, to).await?;
    let days = analytics.mfa_days(from, to).await?;
    let current = state.storage.users().stats().await?;

    let (mut users, mut with_mfa, mut with_totp, mut with_passkey) = (
        opening.users,
        opening.with_mfa,
        opening.with_totp,
        opening.with_passkey,
    );
    let series = days
        .iter()
        .zip(&new_users)
        .map(|(day, signed_up)| {
            users += signed_up.count;
            with_mfa += day.new_with_mfa;
            with_totp += day.new_totp;
            with_passkey += day.new_passkey;
            MfaPoint {
                date: day.date.to_string(),
                new_with_mfa: day.new_with_mfa,
                new_totp: day.new_totp,
                new_passkey: day.new_passkey,
                users,
                with_mfa,
                with_totp,
                with_passkey,
                adoption_rate: percent(with_mfa, users),
            }
        })
        .collect();
    Ok(Json(MfaResponse {
        from: from.to_string(),
        to: to.to_string(),
        current: MfaCurrent {
            users: current.total,
            with_mfa: current.with_2fa,
            with_totp: current.with_totp,
            with_passkey: current.with_passkeys,
            adoption_rate: percent(current.with_2fa as i64, current.total as i64),
        },
        series,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(from: Option<&str>, to: Option<&str>) -> RangeQuery {
        RangeQuery {
            from: from.map(str::to_string),
            to: to.map(str::to_string),
            granularity: None,
        }
    }

    fn d(s: &str) -> NaiveDate {
        NaiveDate::parse_from_str(s, "%Y-%m-%d").unwrap()
    }

    #[test]
    fn the_range_defaults_to_the_last_30_days() {
        let (from, to) = parse_range(&q(None, None), d("2026-10-28"), MAX_DAYS).unwrap();
        assert_eq!((from, to), (d("2026-09-29"), d("2026-10-28")));
        let (from, to) =
            parse_range(&q(None, Some("2026-03-31")), d("2026-10-28"), MAX_DAYS).unwrap();
        assert_eq!((from, to), (d("2026-03-02"), d("2026-03-31")));
    }

    #[test]
    fn a_bad_unordered_or_oversized_range_is_a_400() {
        let today = d("2026-10-28");
        for bad in [
            q(Some("28/10/2026"), None),
            q(Some("2026-10-30"), Some("2026-10-01")),
            q(Some("2025-01-01"), Some("2026-10-28")),
            q(None, Some("tomorrow")),
        ] {
            let err = parse_range(&bad, today, MAX_DAYS).unwrap_err();
            assert_eq!(err.status(), axum::http::StatusCode::BAD_REQUEST);
        }
        // A year and a day is the longest.
        assert!(parse_range(&q(Some("2026-01-01"), Some("2026-12-31")), today, MAX_DAYS).is_ok());
        assert!(parse_range(&q(Some("2024-12-31"), Some("2026-01-01")), today, MAX_DAYS).is_err());
    }

    #[test]
    fn months_are_counted_by_calendar_month() {
        assert_eq!(months_spanned(d("2026-10-31"), d("2026-11-01")), 2);
        assert_eq!(months_spanned(d("2025-01-15"), d("2026-12-01")), 24);
        assert_eq!(months_spanned(d("2025-01-15"), d("2027-01-01")), 25);
    }

    #[test]
    fn percent_rounds_to_one_decimal_and_survives_zero() {
        assert_eq!(percent(1, 3), 33.3);
        assert_eq!(percent(2, 3), 66.7);
        assert_eq!(percent(0, 0), 0.0);
        assert_eq!(percent(5, 5), 100.0);
    }

    // ── Through the router (DB-backed: each returns at once without LULLABY_TEST_DATABASE_URL) ──

    use axum::http::{Method, StatusCode};
    use lullaby_common::{LoginAttempt, UserRole, UserStatus};
    use serde_json::{json, Value};

    use crate::middleware::suspension_tests::{call, make_user, session_token};
    use crate::test_support::{app_for, test_database_url, test_state};

    async fn get_json(app: &axum::Router, token: &str, uri: &str) -> (StatusCode, Value) {
        let res = call(app, Method::GET, uri, token, None).await;
        (res.status, res.json())
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn analytics_routes_are_admin_only_and_bound_their_range() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (token, _) = session_token(&state, &admin).await;
        let user = make_user(&state, UserStatus::Active, UserRole::User).await;
        let (user_token, _) = session_token(&state, &user).await;

        for route in ["signups", "active-users", "sign-ins", "mfa"] {
            let uri = format!("/admin/analytics/{route}");
            let res = call(&app, Method::GET, &uri, &user_token, None).await;
            assert_eq!(res.status, StatusCode::FORBIDDEN, "{route}: a plain user");
            let (status, body) = get_json(&app, &token, &uri).await;
            assert_eq!(status, StatusCode::OK, "{route}: {body}");
            // The default is the last 30 days, ending today.
            let today = Utc::now().date_naive().to_string();
            assert_eq!(body["to"], json!(today), "{route}");
            for (query, why) in [
                ("from=2026-13-01", "a date that is not one"),
                ("from=2026-10-10&to=2026-10-01", "from after to"),
                ("from=2024-01-01&to=2026-01-01", "more than a year"),
            ] {
                let (status, body) = get_json(&app, &token, &format!("{uri}?{query}")).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{route}: {why}: {body}");
            }
        }
        let (status, _) = get_json(
            &app,
            &token,
            "/admin/analytics/active-users?granularity=year",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _) = get_json(
            &app,
            &token,
            "/admin/analytics/active-users?granularity=month&from=2024-01-01&to=2026-01-01",
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "more than 24 months");
        let res = crate::test_support::send(
            &app,
            axum::http::Request::builder()
                .uri("/admin/analytics/signups")
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn analytics_routes_count_todays_real_rows() {
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let app = app_for(state.clone()).await;
        let admin = make_user(&state, UserStatus::Active, UserRole::Admin).await;
        let (token, _) = session_token(&state, &admin).await;
        let today = Utc::now().date_naive().to_string();

        // The admin account itself was created today; two sign-ins today, one failed.
        let mut ok = LoginAttempt::success(admin.id, &admin.email, "", "");
        ok.login_method = Some(lullaby_common::LoginMethod::Passkey);
        state.storage.audit().record_login(&ok).await.unwrap();
        let bad = LoginAttempt::failure(
            &admin.email,
            lullaby_common::LoginFailureReason::InvalidCredentials,
            "",
            "",
        )
        .with_login_method(lullaby_common::LoginMethod::Passkey);
        state.storage.audit().record_login(&bad).await.unwrap();

        let (_, signups) = get_json(
            &app,
            &token,
            &format!("/admin/analytics/signups?from={today}&to={today}"),
        )
        .await;
        assert_eq!(signups["series"].as_array().unwrap().len(), 1);
        assert!(signups["total"].as_i64().unwrap() >= 1, "{signups}");

        let (_, active) = get_json(
            &app,
            &token,
            &format!("/admin/analytics/active-users?from={today}&to={today}"),
        )
        .await;
        assert!(
            active["series"][0]["count"].as_i64().unwrap() >= 1,
            "{active}"
        );
        assert!(active["latest"]["dau"].as_i64().unwrap() >= 1);
        assert!(
            active["latest"]["mau"].as_i64().unwrap() >= active["latest"]["dau"].as_i64().unwrap()
        );
        // A month request is widened to whole months and says so.
        let (_, monthly) = get_json(
            &app,
            &token,
            "/admin/analytics/active-users?granularity=month&from=2026-03-10&to=2026-04-02",
        )
        .await;
        assert_eq!(
            (&monthly["from"], &monthly["to"]),
            (&json!("2026-03-01"), &json!("2026-04-30"))
        );
        assert_eq!(monthly["series"].as_array().unwrap().len(), 2);

        let (_, sign_ins) = get_json(
            &app,
            &token,
            &format!("/admin/analytics/sign-ins?from={today}&to={today}"),
        )
        .await;
        let passkey = sign_ins["methods"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["method"] == json!("passkey"))
            .expect("passkey row");
        assert!(
            passkey["success"].as_i64().unwrap() >= 1 && passkey["failure"].as_i64().unwrap() >= 1
        );
        assert_eq!(sign_ins["days"].as_array().unwrap().len(), 1);
        assert!(sign_ins["totals"]["failure"].as_i64().unwrap() >= 1);

        let (_, mfa) = get_json(
            &app,
            &token,
            "/admin/analytics/mfa?from=2026-10-20&to=2026-10-26",
        )
        .await;
        let series = mfa["series"].as_array().unwrap();
        assert_eq!(series.len(), 7);
        let totals: Vec<i64> = series
            .iter()
            .map(|p| p["users"].as_i64().unwrap())
            .collect();
        assert!(
            totals.windows(2).all(|w| w[0] <= w[1]),
            "running totals only grow: {totals:?}"
        );
        assert!(mfa["current"]["users"].as_u64().unwrap() >= 1);
    }
}
