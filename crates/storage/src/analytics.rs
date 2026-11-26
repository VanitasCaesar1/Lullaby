//! Console analytics: time series counted in the database, over a date range.
//!
//! Every query takes a half-open UTC range `[from, to)` of whole days and reads only rows inside
//! it (the caller caps the range), through an index:
//! - sign-ups: `users (created_at)` (migration 057);
//! - sign-ins and active users: `login_attempts (timestamp)` and the partial covering index of
//!   successful sign-ins (migration 057);
//! - MFA: the accounts that have a factor, not every account (`users (id) WHERE totp_enabled`,
//!   `passkeys`, and the few `User.Mfa.Totp.Enabled` audit rows through `audit_logs (key)`).
//!
//! Days are UTC. A day with nothing in it is zero-filled here, not left to the caller.
//!
//! What the numbers are, and are not:
//! - Sign-ups count accounts that still exist (a deleted account leaves no row).
//! - "Active" is a successful sign-in on that day (or month). Lullaby sees a person only when
//!   they sign in; an app session that runs on a refresh token is not visible here. Sign-ins are
//!   kept for the retention window, so a range older than that is empty.
//! - MFA series count accounts that have a factor now, by the day the first one was enrolled. An
//!   account that turned its factor off is not counted at all. A TOTP factor with no audit row
//!   (enabled before the audit log existed) has no date and counts in the opening total.

use std::collections::BTreeMap;

use chrono::{DateTime, Datelike, Duration, NaiveDate, NaiveTime, Utc};
use lullaby_common::{Error, Result};
use sqlx::PgPool;

/// The audit key written when an account turns on an authenticator app.
const TOTP_ENABLED_KEY: &str = lullaby_common::audit::key::USER_MFA_TOTP_ENABLED;

/// One bucket of a count series. `date` is the day, or the first day of the month.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bucket {
    pub date: NaiveDate,
    pub count: i64,
}

/// What an active-user bucket spans.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Granularity {
    Day,
    Month,
}

/// Successful and failed sign-ins of one method on one day. A sign-in with no recorded method is
/// `unknown`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignInRow {
    pub date: NaiveDate,
    pub method: String,
    pub success: i64,
    pub failure: i64,
}

/// New accounts with a factor on one day.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaDay {
    pub date: NaiveDate,
    /// Accounts whose first factor (of any kind) was enrolled this day.
    pub new_with_mfa: i64,
    pub new_totp: i64,
    pub new_passkey: i64,
}

/// Counts before the range starts, the base the running totals build on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MfaOpening {
    pub users: i64,
    pub with_mfa: i64,
    pub with_totp: i64,
    pub with_passkey: i64,
}

/// First instant of `day` (UTC).
pub fn day_start(day: NaiveDate) -> DateTime<Utc> {
    day.and_time(NaiveTime::MIN).and_utc()
}

/// First day of the month of `day`.
pub fn month_start(day: NaiveDate) -> NaiveDate {
    day.with_day(1).unwrap_or(day)
}

/// First day of the month after `day`'s.
pub fn next_month(day: NaiveDate) -> NaiveDate {
    let first = month_start(day);
    let (y, m) = if first.month() == 12 {
        (first.year() + 1, 1)
    } else {
        (first.year(), first.month() + 1)
    };
    NaiveDate::from_ymd_opt(y, m, 1).unwrap_or(first)
}

/// Every bucket start from `from` to `to`, inclusive.
fn bucket_starts(from: NaiveDate, to: NaiveDate, granularity: Granularity) -> Vec<NaiveDate> {
    let mut out = Vec::new();
    let mut at = match granularity {
        Granularity::Day => from,
        Granularity::Month => month_start(from),
    };
    while at <= to {
        out.push(at);
        at = match granularity {
            Granularity::Day => at + Duration::days(1),
            Granularity::Month => next_month(at),
        };
    }
    out
}

/// `rows` laid on every bucket of the range, zero where there is no row.
fn zero_filled(
    from: NaiveDate,
    to: NaiveDate,
    granularity: Granularity,
    rows: Vec<(NaiveDate, i64)>,
) -> Vec<Bucket> {
    let by_date: BTreeMap<NaiveDate, i64> = rows.into_iter().collect();
    bucket_starts(from, to, granularity)
        .into_iter()
        .map(|date| Bucket {
            date,
            count: by_date.get(&date).copied().unwrap_or(0),
        })
        .collect()
}

fn storage(what: &'static str) -> impl Fn(sqlx::Error) -> Error {
    move |e| Error::Storage(format!("Failed to read {what} analytics: {e}"))
}

#[derive(Clone)]
pub struct AnalyticsStore {
    pool: PgPool,
}

impl AnalyticsStore {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// New accounts per day over `from..=to`.
    pub async fn signups(&self, from: NaiveDate, to: NaiveDate) -> Result<Vec<Bucket>> {
        let rows: Vec<(NaiveDate, i64)> = sqlx::query_as(
            "SELECT (created_at AT TIME ZONE 'UTC')::date, COUNT(*) FROM users \
             WHERE created_at >= $1 AND created_at < $2 GROUP BY 1",
        )
        .bind(day_start(from))
        .bind(day_start(to + Duration::days(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("sign-up"))?;
        Ok(zero_filled(from, to, Granularity::Day, rows))
    }

    /// Accounts that signed in successfully, per day or per calendar month. A month bucket covers
    /// the whole month, so the range is widened to whole months by the caller.
    pub async fn active_users(
        &self,
        from: NaiveDate,
        to: NaiveDate,
        granularity: Granularity,
    ) -> Result<Vec<Bucket>> {
        let bucket = match granularity {
            Granularity::Day => "(timestamp AT TIME ZONE 'UTC')::date",
            Granularity::Month => "date_trunc('month', timestamp AT TIME ZONE 'UTC')::date",
        };
        let (start, end) = match granularity {
            Granularity::Day => (from, to + Duration::days(1)),
            Granularity::Month => (month_start(from), next_month(to)),
        };
        let rows: Vec<(NaiveDate, i64)> = sqlx::query_as(&format!(
            "SELECT {bucket}, COUNT(DISTINCT user_id) FROM login_attempts \
             WHERE success AND user_id IS NOT NULL AND timestamp >= $1 AND timestamp < $2 \
             GROUP BY 1"
        ))
        .bind(day_start(start))
        .bind(day_start(end))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("active-user"))?;
        Ok(zero_filled(from, to, granularity, rows))
    }

    /// Accounts with a successful sign-in since `since`: one call for today's actives, one for
    /// the last 30 days'.
    pub async fn active_since(&self, since: DateTime<Utc>) -> Result<i64> {
        let (n,): (i64,) = sqlx::query_as(
            "SELECT COUNT(DISTINCT user_id) FROM login_attempts \
             WHERE success AND user_id IS NOT NULL AND timestamp >= $1",
        )
        .bind(since)
        .fetch_one(&self.pool)
        .await
        .map_err(storage("active-user"))?;
        Ok(n)
    }

    /// Successful and failed sign-ins per day and method over `from..=to`. Only days and methods
    /// with a sign-in have a row.
    pub async fn sign_ins(&self, from: NaiveDate, to: NaiveDate) -> Result<Vec<SignInRow>> {
        let rows: Vec<(NaiveDate, String, i64, i64)> = sqlx::query_as(
            "SELECT (timestamp AT TIME ZONE 'UTC')::date AS day, \
                    COALESCE(login_method, 'unknown') AS method, \
                    COUNT(*) FILTER (WHERE success), COUNT(*) FILTER (WHERE NOT success) \
             FROM login_attempts WHERE timestamp >= $1 AND timestamp < $2 \
             GROUP BY 1, 2 ORDER BY 1, 2",
        )
        .bind(day_start(from))
        .bind(day_start(to + Duration::days(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("sign-in"))?;
        Ok(rows
            .into_iter()
            .map(|(date, method, success, failure)| SignInRow {
                date,
                method,
                success,
                failure,
            })
            .collect())
    }

    /// The accounts that have a factor, with the date each factor was enrolled (`-infinity` for a
    /// TOTP factor with no audit row): the CTE of the two MFA queries below.
    /// The key is a constant of this crate, not input, so it is written into the text.
    fn factors() -> String {
        format!(
            "WITH totp AS ( \
                SELECT u.id, COALESCE(e.at, '-infinity'::timestamptz) AS at FROM users u \
                LEFT JOIN (SELECT user_id, MAX(timestamp) AS at FROM audit_logs \
                           WHERE key = '{TOTP_ENABLED_KEY}' GROUP BY user_id) e \
                       ON e.user_id = u.id \
                WHERE u.totp_enabled AND u.totp_secret IS NOT NULL), \
            pk AS (SELECT user_id AS id, MIN(created_at) AS at FROM passkeys GROUP BY user_id), \
            f AS (SELECT COALESCE(t.id, p.id) AS id, t.at AS totp_at, p.at AS pk_at, \
                         LEAST(t.at, p.at) AS any_at \
                  FROM totp t FULL JOIN pk p ON p.id = t.id)"
        )
    }

    /// Accounts and factors before `from`.
    pub async fn mfa_opening(&self, from: NaiveDate) -> Result<MfaOpening> {
        let before = day_start(from);
        let (users,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM users WHERE created_at < $1")
            .bind(before)
            .fetch_one(&self.pool)
            .await
            .map_err(storage("MFA"))?;
        let (with_mfa, with_totp, with_passkey): (i64, i64, i64) = sqlx::query_as(&format!(
            "{} SELECT COUNT(*) FILTER (WHERE any_at < $1), COUNT(*) FILTER (WHERE totp_at < $1), \
                    COUNT(*) FILTER (WHERE pk_at < $1) FROM f",
            Self::factors()
        ))
        .bind(before)
        .fetch_one(&self.pool)
        .await
        .map_err(storage("MFA"))?;
        Ok(MfaOpening {
            users,
            with_mfa,
            with_totp,
            with_passkey,
        })
    }

    /// Accounts whose first factor was enrolled on each day of `from..=to`, and TOTP and passkey
    /// enrolments of the day. Zero-filled.
    pub async fn mfa_days(&self, from: NaiveDate, to: NaiveDate) -> Result<Vec<MfaDay>> {
        let rows: Vec<(NaiveDate, i64, i64, i64)> = sqlx::query_as(&format!(
            "{} SELECT d, SUM(a)::bigint, SUM(b)::bigint, SUM(c)::bigint FROM ( \
                 SELECT (any_at AT TIME ZONE 'UTC')::date AS d, 1 AS a, 0 AS b, 0 AS c FROM f \
                     WHERE any_at >= $1 AND any_at < $2 \
                 UNION ALL \
                 SELECT (totp_at AT TIME ZONE 'UTC')::date, 0, 1, 0 FROM f \
                     WHERE totp_at >= $1 AND totp_at < $2 \
                 UNION ALL \
                 SELECT (pk_at AT TIME ZONE 'UTC')::date, 0, 0, 1 FROM f \
                     WHERE pk_at >= $1 AND pk_at < $2) x GROUP BY d",
            Self::factors()
        ))
        .bind(day_start(from))
        .bind(day_start(to + Duration::days(1)))
        .fetch_all(&self.pool)
        .await
        .map_err(storage("MFA"))?;
        let by_date: BTreeMap<NaiveDate, (i64, i64, i64)> = rows
            .into_iter()
            .map(|(d, a, b, c)| (d, (a, b, c)))
            .collect();
        Ok(bucket_starts(from, to, Granularity::Day)
            .into_iter()
            .map(|date| {
                let (new_with_mfa, new_totp, new_passkey) =
                    by_date.get(&date).copied().unwrap_or((0, 0, 0));
                MfaDay {
                    date,
                    new_with_mfa,
                    new_totp,
                    new_passkey,
                }
            })
            .collect())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(y: i32, m: u32, day: u32) -> NaiveDate {
        NaiveDate::from_ymd_opt(y, m, day).unwrap()
    }

    #[test]
    fn day_buckets_cover_the_range_and_zero_fill() {
        let out = zero_filled(
            d(2026, 10, 1),
            d(2026, 10, 4),
            Granularity::Day,
            vec![(d(2026, 10, 2), 7), (d(2026, 10, 4), 1)],
        );
        let counts: Vec<i64> = out.iter().map(|b| b.count).collect();
        assert_eq!(counts, vec![0, 7, 0, 1]);
        assert_eq!(out[0].date, d(2026, 10, 1));
    }

    #[test]
    fn month_buckets_start_on_the_first_and_cross_a_year() {
        let out = zero_filled(
            d(2026, 11, 15),
            d(2027, 2, 3),
            Granularity::Month,
            vec![(d(2026, 12, 1), 4)],
        );
        let dates: Vec<NaiveDate> = out.iter().map(|b| b.date).collect();
        assert_eq!(
            dates,
            vec![d(2026, 11, 1), d(2026, 12, 1), d(2027, 1, 1), d(2027, 2, 1)]
        );
        assert_eq!(out[1].count, 4);
        assert_eq!(next_month(d(2026, 12, 31)), d(2027, 1, 1));
    }
}
