//! Adaptive MFA: signals that force the MFA step on a sign-in that would otherwise skip it.
//! Settings: `sign_in_experience.mfa.adaptive` (`lullaby_common::AdaptiveMfa`), all off by default.
//!
//! [`adaptive_reason`] is called once per successful first factor: a password (`POST /login`,
//! `POST /login/phone`) and every passwordless sign-in (SMS and email codes, magic links, social
//! and upstream ID tokens, all through
//! `mfa_policy::passwordless_second_factor`), after the credential check and before tokens are
//! issued. It takes a [`SignInContext`] and returns the first rule that fires, in this order:
//!
//! | reason            | fires when                                                              |
//! |-------------------|-------------------------------------------------------------------------|
//! | `password_breached` | the password just proven is in a known breach (password paths only; always evaluated) |
//! | `recent_failures` | the account had failed checks from 4 or more distinct addresses this hour (always evaluated) |
//! | `new_country`     | the IP resolves to a country the user has no successful login from in the last 90 days (and has at least one login with a known country) |
//! | `untrusted_device`| the client sent a device fingerprint and it is not a trusted device     |
//! | `inactivity`      | the last successful login is older than `inactivity_days`               |
//! | `geo_velocity`    | the last successful login, under 60 minutes ago, was from another country |
//!
//! The first two are the security reasons: they ignore the `mfa.adaptive` switches
//! and the `no_prompt` policy, because they only ever force a step for a person who already has a
//! second factor. The four below them are evaluated only when their switch is on, and not at all
//! under `no_prompt`. A missing GeoIP database, an address with
//! no country, or a login-history row with no country is "unknown", never a signal: nobody is
//! prompted because a lookup failed. A user with no earlier login is not inactive, and a user with
//! no known country in 90 days has no baseline to be "new" against (this is also what keeps a
//! fresh deploy from prompting everyone).
//!
//! # What a reason does
//!
//! * The user has a second factor: the MFA step is required even when the device is trusted. On
//!   the password paths the `mfa_required` response carries `"reason": "<snake_case>"`; on the
//!   passwordless paths it does not (their response is byte-identical to what it was before
//!   adaptive MFA reached them). Either way the reason is kept with the challenge
//!   (`mfa_reason:<mfa_token>`), and the `Interaction.SignIn.Submit` event written when the
//!   challenge is passed carries `metadata.adaptive_reason`.
//! * The user has none: the login is not blocked (nobody is locked out of an account that never
//!   set up MFA). The sign-in event carries the same audit metadata, and on the password paths
//!   the new-device alert email goes out.
//!
//! The history comes from `login_attempts`, which the retention job trims (`login_history_days`,
//! default 90). Inactivity therefore also reads `users.last_login`, so it still works past that.
//! The evaluation costs at most two history queries (countries, last login), one read of the
//! user's trusted-device list, and one GeoIP lookup.

use chrono::{DateTime, Duration, Utc};
use lullaby_common::{AdaptiveMfa, MfaPolicy};
use lullaby_storage::LastSuccessfulLogin;

use crate::AppState;

/// How far back "a country the user has signed in from" looks.
const NEW_COUNTRY_WINDOW_DAYS: i64 = 90;
/// Two sign-ins from different countries closer than this are geo-velocity.
const GEO_VELOCITY_WINDOW_MINUTES: i64 = 60;
/// Cache key prefix holding the reason of an MFA challenge, next to `mfa_challenge:`.
const REASON_PREFIX: &str = "mfa_reason:";

/// Why a sign-in was singled out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AdaptiveReason {
    NewCountry,
    UntrustedDevice,
    Inactivity,
    GeoVelocity,
    /// Failed checks from several addresses against this account this hour (S2 at soft).
    RecentFailures,
    /// The password just proven is in a known breach.
    PasswordBreached,
}

impl AdaptiveReason {
    /// The stable wire name (response `reason`, audit `adaptive_reason`).
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::NewCountry => "new_country",
            Self::UntrustedDevice => "untrusted_device",
            Self::Inactivity => "inactivity",
            Self::GeoVelocity => "geo_velocity",
            Self::RecentFailures => "recent_failures",
            Self::PasswordBreached => "password_breached",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        [
            Self::NewCountry,
            Self::UntrustedDevice,
            Self::Inactivity,
            Self::GeoVelocity,
            Self::RecentFailures,
            Self::PasswordBreached,
        ]
        .into_iter()
        .find(|r| r.as_str() == s)
    }
}

/// Tell the holder an adaptive rule fired on a sign-in that could not be challenged (the person
/// has no second factor, or the sign-in cannot show a step): the `adaptive_signal` alert. The two
/// security reasons have alerts of their own (`password_breached`, `signed_in_after_failures`),
/// so they raise nothing here. `email` is false on a path that already sends the new-sign-in
/// e-mail, so a person never gets two.
pub(crate) async fn raise_unchallenged(
    state: &AppState,
    user_id: uuid::Uuid,
    reason: AdaptiveReason,
    email: bool,
) {
    if matches!(
        reason,
        AdaptiveReason::RecentFailures | AdaptiveReason::PasswordBreached
    ) {
        return;
    }
    super::security_alert::raise_account(
        state,
        None,
        super::security_alert::AlertKind::AdaptiveSignal,
        user_id,
        email,
    )
    .await;
}

/// What the adaptive rules need to know about one sign-in.
#[derive(Debug, Clone)]
pub(crate) struct SignInContext<'a> {
    /// The client address from `login::extract_ip` (empty when unknown).
    pub ip: String,
    /// What the client sent as a device fingerprint, if anything: the body field on the password
    /// routes, `X-Device-Fingerprint` on the others.
    pub device_fingerprint: Option<String>,
    /// The first factor, as an `amr` method (`lullaby_common::amr::method`).
    pub first_factor: &'a str,
    /// The password just proven is in a known breach (password paths only).
    pub password_breached: bool,
}

impl<'a> SignInContext<'a> {
    /// A passwordless sign-in: the resolved client address, and the device fingerprint the client
    /// sent in `X-Device-Fingerprint` (these bodies have no field for one).
    pub(crate) fn from_headers(headers: &axum::http::HeaderMap, first_factor: &'a str) -> Self {
        let device_fingerprint = headers
            .get("x-device-fingerprint")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .map(str::to_string);
        Self {
            ip: super::login::extract_ip(headers),
            device_fingerprint,
            first_factor,
            password_breached: false,
        }
    }

    /// A password sign-in (`/login`, `/login/phone`): the fingerprint is the body's
    /// `device_fingerprint`, as it always was there.
    pub(crate) fn for_password(
        headers: &axum::http::HeaderMap,
        device_fingerprint: Option<&str>,
    ) -> Self {
        Self {
            ip: super::login::extract_ip(headers),
            device_fingerprint: device_fingerprint
                .filter(|f| !f.is_empty())
                .map(str::to_string),
            first_factor: lullaby_common::amr::method::PASSWORD,
            password_breached: false,
        }
    }
}

/// The first adaptive rule that fires for a user who just passed a first factor, or `None`.
///
/// The two security reasons come first and are always evaluated: a breached
/// password, then failures from several addresses against the account. The four configurable
/// rules follow, only when their switch is on and the policy is not `no_prompt`.
///
/// If the sign-in experience row cannot be read there is no configurable signal (logged at
/// error): the sign-in path writes a session straight after, and that fails on the same database.
pub(crate) async fn adaptive_reason(
    state: &AppState,
    user: &lullaby_common::User,
    ctx: &SignInContext<'_>,
) -> Option<AdaptiveReason> {
    if ctx.password_breached {
        return Some(AdaptiveReason::PasswordBreached);
    }
    if crate::protection::account_level(state, user.id).await
        >= lullaby_common::protection::Level::Soft
    {
        return Some(AdaptiveReason::RecentFailures);
    }
    let exp = match state.storage.sign_in_experience().get().await {
        Ok(exp) => exp,
        Err(e) => {
            tracing::error!(error = %e, "sign_in_experience unavailable; adaptive MFA skipped");
            return None;
        }
    };
    if exp.mfa.policy == MfaPolicy::NoPrompt || !exp.mfa.adaptive.any() {
        return None;
    }
    evaluate(
        state,
        &exp.mfa.adaptive,
        user,
        &ctx.ip,
        ctx.device_fingerprint.as_deref(),
    )
    .await
}

async fn evaluate(
    state: &AppState,
    cfg: &AdaptiveMfa,
    user: &lullaby_common::User,
    ip: &str,
    device_fingerprint: Option<&str>,
) -> Option<AdaptiveReason> {
    let now = Utc::now();
    let audit = state.storage.audit();

    let country = if cfg.new_country || cfg.geo_velocity {
        let code = state
            .geoip
            .lookup(ip)
            .and_then(|g| g.country_code)
            .filter(|c| !c.is_empty());
        if code.is_none() {
            tracing::debug!(user_id = %user.id, "adaptive MFA: no country for this address");
        }
        code
    } else {
        None
    };

    if cfg.new_country {
        if let Some(current) = country.as_deref() {
            let since = now - Duration::days(NEW_COUNTRY_WINDOW_DAYS);
            match audit.successful_countries_since(user.id, since).await {
                Ok(seen) if is_new_country(current, &seen) => {
                    return Some(AdaptiveReason::NewCountry)
                }
                Ok(_) => {}
                Err(e) => {
                    tracing::warn!(user_id = %user.id, error = %e, "adaptive MFA: country history unreadable")
                }
            }
        }
    }

    if cfg.untrusted_device {
        if let Some(fp) = device_fingerprint.filter(|f| !f.is_empty()) {
            if !super::devices::is_device_trusted(state, user.id, fp).await {
                return Some(AdaptiveReason::UntrustedDevice);
            }
        }
    }

    if cfg.inactivity_days.is_some() || cfg.geo_velocity {
        let last = match audit.last_successful(user.id).await {
            Ok(last) => last,
            Err(e) => {
                tracing::warn!(user_id = %user.id, error = %e, "adaptive MFA: last login unreadable");
                None
            }
        };
        if let Some(days) = cfg.inactivity_days {
            if is_inactive(last.as_ref(), user.last_login, days, now) {
                return Some(AdaptiveReason::Inactivity);
            }
        }
        if cfg.geo_velocity && is_geo_velocity(last.as_ref(), country.as_deref(), now) {
            return Some(AdaptiveReason::GeoVelocity);
        }
    }
    None
}

/// `current` is absent from a non-empty history. An empty history is no baseline, not a signal.
fn is_new_country(current: &str, seen: &[String]) -> bool {
    !seen.is_empty() && !seen.iter().any(|c| c.eq_ignore_ascii_case(current))
}

/// The newest sign-in on record (history row or `users.last_login`) is older than `days`. No
/// record at all is a brand-new account, which is not inactive.
fn is_inactive(
    last: Option<&LastSuccessfulLogin>,
    user_last_login: Option<DateTime<Utc>>,
    days: u16,
    now: DateTime<Utc>,
) -> bool {
    let newest = [last.map(|l| l.created_at), user_last_login]
        .into_iter()
        .flatten()
        .max();
    newest.is_some_and(|at| now - at > Duration::days(i64::from(days)))
}

/// The last sign-in was under an hour ago and from a different, known country than `current`.
fn is_geo_velocity(
    last: Option<&LastSuccessfulLogin>,
    current: Option<&str>,
    now: DateTime<Utc>,
) -> bool {
    let (Some(last), Some(current)) = (last, current) else {
        return false;
    };
    let Some(previous) = last.country_code.as_deref().filter(|c| !c.is_empty()) else {
        return false;
    };
    let age = now - last.created_at;
    age <= Duration::minutes(GEO_VELOCITY_WINDOW_MINUTES) && !previous.eq_ignore_ascii_case(current)
}

/// Keep `reason` with the MFA challenge `mfa_id` so the sign-in that completes it can audit it.
/// A failed write is logged: the response still carries the reason, and the challenge stands.
pub(crate) async fn remember_reason(state: &AppState, mfa_id: &str, reason: AdaptiveReason) {
    if let Err(e) = state
        .storage
        .sessions()
        .store_temp(
            &format!("{REASON_PREFIX}{mfa_id}"),
            reason.as_str(),
            state.config.security.mfa_challenge_ttl_secs,
        )
        .await
    {
        tracing::warn!(error = %e, "Failed to store adaptive MFA reason");
    }
}

/// The reason kept with challenge `mfa_id`, removed. Call it only with an id whose
/// `mfa_challenge:` entry was found, so the key is never built from an unchecked token. `None` when the challenge had none.
pub(crate) async fn take_reason(state: &AppState, mfa_id: &str) -> Option<AdaptiveReason> {
    let key = format!("{REASON_PREFIX}{mfa_id}");
    let sessions = state.storage.sessions();
    let stored = sessions.get_temp(&key).await.ok().flatten();
    if stored.is_some() {
        let _ = sessions.delete_temp(&key).await;
    }
    stored.as_deref().and_then(AdaptiveReason::parse)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn last(minutes_ago: i64, country: Option<&str>) -> LastSuccessfulLogin {
        LastSuccessfulLogin {
            created_at: Utc::now() - Duration::minutes(minutes_ago),
            country_code: country.map(str::to_string),
            ip: String::new(),
        }
    }

    #[test]
    fn reason_names_are_stable_and_parse_back() {
        for (r, s) in [
            (AdaptiveReason::NewCountry, "new_country"),
            (AdaptiveReason::UntrustedDevice, "untrusted_device"),
            (AdaptiveReason::Inactivity, "inactivity"),
            (AdaptiveReason::GeoVelocity, "geo_velocity"),
            (AdaptiveReason::RecentFailures, "recent_failures"),
            (AdaptiveReason::PasswordBreached, "password_breached"),
        ] {
            assert_eq!(r.as_str(), s);
            assert_eq!(AdaptiveReason::parse(s), Some(r));
        }
        assert_eq!(AdaptiveReason::parse("NewCountry"), None);
        assert_eq!(AdaptiveReason::parse(""), None);
    }

    #[test]
    fn new_country_needs_a_baseline() {
        let seen = vec!["IN".to_string(), "AE".to_string()];
        assert!(is_new_country("US", &seen));
        assert!(!is_new_country("IN", &seen));
        assert!(!is_new_country("in", &seen));
        assert!(!is_new_country("US", &[]), "no history, no baseline");
    }

    #[test]
    fn inactivity_needs_an_earlier_login() {
        let now = Utc::now();
        assert!(!is_inactive(None, None, 30, now), "brand-new account");
        let old = last(60 * 24 * 40, None);
        assert!(is_inactive(Some(&old), None, 30, now));
        assert!(!is_inactive(Some(&old), None, 60, now));
        // History trimmed by retention: users.last_login still tells.
        assert!(is_inactive(None, Some(now - Duration::days(120)), 90, now));
        // The newer of the two wins.
        assert!(!is_inactive(
            Some(&last(60, None)),
            Some(now - Duration::days(120)),
            30,
            now
        ));
    }

    #[test]
    fn geo_velocity_needs_two_known_countries_inside_an_hour() {
        let now = Utc::now();
        assert!(is_geo_velocity(
            Some(&last(10, Some("IN"))),
            Some("US"),
            now
        ));
        assert!(!is_geo_velocity(
            Some(&last(10, Some("IN"))),
            Some("IN"),
            now
        ));
        assert!(!is_geo_velocity(
            Some(&last(61, Some("IN"))),
            Some("US"),
            now
        ));
        assert!(!is_geo_velocity(Some(&last(10, None)), Some("US"), now));
        assert!(!is_geo_velocity(Some(&last(10, Some("IN"))), None, now));
        assert!(!is_geo_velocity(None, Some("US"), now));
    }
}

#[cfg(test)]
pub(super) mod handler_tests {
    //! DB-backed: each test returns at once when `LULLABY_TEST_DATABASE_URL` is unset. They
    //! change the one global sign-in experience row, so each holds `ROW_LOCK` and puts the
    //! original row back before it releases it. GeoIP is a fixed table (`GeoIpResolver::with_fixed`):
    //! `IN_IP` is in India, `US_IP` in the United States, anything else has no country.

    use std::sync::Arc;

    use axum::{http::Method, http::StatusCode, Router};
    use lullaby_common::audit::{key as audit_key, StoredAuditEvent};
    use lullaby_common::{LoginAttempt, SignInExperience, User};
    use lullaby_storage::GeoIpResolver;
    use serde_json::{json, Value};
    use uuid::Uuid;

    use super::*;
    use crate::handlers::sign_in_experience::tests::ROW_LOCK;
    use crate::test_support::{
        app_for, request_json_with, test_database_url, test_state, test_state_with, TestResponse,
    };

    const PASSWORD: &str = "Str0ng-Passw0rd";
    const IN_IP: &str = "203.0.113.10";
    const US_IP: &str = "198.51.100.20";
    const TRUSTED: &str = "fp-trusted-device";
    const OTHER_DEVICE: &str = "fp-some-other-device";

    async fn password_hash() -> String {
        lullaby_core::PasswordService::hash_async(PASSWORD.to_string())
            .await
            .unwrap()
    }

    async fn state_with_geo(geo: bool) -> AppState {
        let mut state = test_state().await;
        if geo {
            state.geoip = Arc::new(GeoIpResolver::with_fixed([(IN_IP, "IN"), (US_IP, "US")]));
        }
        state
    }

    async fn set_row(state: &AppState, policy: MfaPolicy, adaptive: AdaptiveMfa) {
        let mut exp = state.storage.sign_in_experience().get().await.unwrap();
        exp.mfa.policy = policy;
        exp.mfa.adaptive = adaptive;
        state
            .storage
            .sign_in_experience()
            .update(&exp, None)
            .await
            .unwrap();
    }

    /// A password user, with a TOTP factor when `totp`, whose `TRUSTED` device is trusted.
    async fn new_user(state: &AppState, hash: &str, totp: bool) -> User {
        let mut user = User::new(
            format!("adaptive-{}@example.invalid", Uuid::new_v4()),
            hash.to_string(),
        );
        // A password signs in only by a proven address.
        user.email_verified = true;
        user.phone = Some(format!(
            "+9199{:08}",
            Uuid::new_v4().as_u128() % 100_000_000
        ));
        user.phone_verified = true;
        if totp {
            user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
            user.totp_enabled = true;
        }
        state.storage.users().create(&user).await.unwrap();
        super::super::devices::trust_device(state, user.id, TRUSTED, "", "").await;
        user
    }

    async fn seed_login(state: &AppState, user: &User, country: Option<&str>, ago: Duration) {
        let mut a = LoginAttempt::success(user.id, &user.email, "192.0.2.1", "seed")
            .with_country_code(country.map(str::to_string));
        a.timestamp = Utc::now() - ago;
        state.storage.audit().record_login(&a).await.unwrap();
    }

    async fn login(app: &Router, user: &User, ip: &str, fp: Option<&str>) -> Value {
        let mut body = json!({"email": user.email, "password": PASSWORD});
        if let Some(fp) = fp {
            body["device_fingerprint"] = json!(fp);
        }
        let res = request_json_with(app, Method::POST, "/login", &body, &[("x-real-ip", ip)]).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        res.json()
    }

    fn assert_challenge(body: &Value, reason: Option<&str>) {
        assert_eq!(body["requires_mfa"], json!(true), "{body}");
        assert!(body["mfa_token"].is_string());
        assert!(body.get("access_token").is_none());
        match reason {
            Some(r) => assert_eq!(body["reason"], json!(r), "{body}"),
            None => assert!(body.get("reason").is_none(), "{body}"),
        }
    }

    fn assert_signed_in(body: &Value) {
        assert!(body["access_token"].is_string(), "{body}");
        assert!(body.get("requires_mfa").is_none(), "{body}");
        assert!(body.get("reason").is_none(), "{body}");
    }

    async fn sign_in_events(state: &AppState, user: &User) -> Vec<StoredAuditEvent> {
        state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some(audit_key::INTERACTION_SIGN_IN_SUBMIT.to_string()),
                actor_id: Some(user.id.to_string()),
                limit: 50,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    async fn restore(state: &AppState, original: &SignInExperience, users: &[&User]) {
        state
            .storage
            .sign_in_experience()
            .update(original, None)
            .await
            .unwrap();
        for u in users {
            state.storage.users().delete(u.id).await.unwrap();
        }
    }

    fn on(f: impl FnOnce(&mut AdaptiveMfa)) -> AdaptiveMfa {
        let mut a = AdaptiveMfa::default();
        f(&mut a);
        a
    }

    /// One sign-in that trips exactly one rule: the switch, the user's last sign-in (country and
    /// age), the address and device of the new sign-in, and the reason it must give.
    struct Case {
        adaptive: AdaptiveMfa,
        country: Option<&'static str>,
        ago: Duration,
        ip: &'static str,
        fp: Option<&'static str>,
        reason: &'static str,
    }

    /// The four single-rule cases. `fp` is the device sent when the rule is not about devices.
    fn rule_cases(fp: Option<&'static str>) -> Vec<Case> {
        vec![
            Case {
                adaptive: on(|a| a.new_country = true),
                country: Some("IN"),
                ago: Duration::days(10),
                ip: US_IP,
                fp,
                reason: "new_country",
            },
            Case {
                adaptive: on(|a| a.untrusted_device = true),
                country: Some("IN"),
                ago: Duration::days(10),
                ip: IN_IP,
                fp: Some(OTHER_DEVICE),
                reason: "untrusted_device",
            },
            Case {
                adaptive: on(|a| a.inactivity_days = Some(30)),
                country: None,
                ago: Duration::days(40),
                ip: IN_IP,
                fp,
                reason: "inactivity",
            },
            Case {
                adaptive: on(|a| a.geo_velocity = true),
                country: Some("US"),
                ago: Duration::minutes(10),
                ip: IN_IP,
                fp,
                reason: "geo_velocity",
            },
        ]
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn each_rule_forces_the_mfa_step_with_its_reason() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        let mut users = Vec::new();

        // `TRUSTED` is a trusted device for every user: only the signal can force the prompt.
        let mut cases = rule_cases(Some(TRUSTED));
        // First hit in the documented order: a new country beats an untrusted device.
        cases.push(Case {
            adaptive: on(|a| {
                a.new_country = true;
                a.untrusted_device = true;
                a.inactivity_days = Some(30);
                a.geo_velocity = true
            }),
            country: Some("US"),
            ago: Duration::minutes(10),
            ip: IN_IP,
            fp: Some(OTHER_DEVICE),
            reason: "new_country",
        });
        for c in cases {
            set_row(&state, MfaPolicy::PromptOnlyAtSignIn, c.adaptive).await;
            let user = new_user(&state, &hash, true).await;
            seed_login(&state, &user, c.country, c.ago).await;
            let body = login(&app, &user, c.ip, c.fp).await;
            assert_challenge(&body, Some(c.reason));
            users.push(user);
        }
        restore(&state, &original, &users.iter().collect::<Vec<_>>()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_signal_a_trusted_device_still_skips_the_step() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        let all = on(|a| {
            a.new_country = true;
            a.untrusted_device = true;
            a.inactivity_days = Some(30);
            a.geo_velocity = true;
        });
        let mut users = Vec::new();

        // Every switch off: history that would trip all four rules changes nothing.
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            AdaptiveMfa::default(),
        )
        .await;
        let u = new_user(&state, &hash, true).await;
        seed_login(&state, &u, Some("US"), Duration::minutes(10)).await;
        assert_signed_in(&login(&app, &u, IN_IP, Some(TRUSTED)).await);
        users.push(u);

        // `no_prompt` turns the whole feature off.
        set_row(&state, MfaPolicy::NoPrompt, all.clone()).await;
        let u = new_user(&state, &hash, true).await;
        seed_login(&state, &u, Some("US"), Duration::minutes(10)).await;
        assert_signed_in(&login(&app, &u, IN_IP, Some(TRUSTED)).await);
        users.push(u);

        set_row(&state, MfaPolicy::PromptOnlyAtSignIn, all.clone()).await;

        // A country already seen in the window, and a recent same-country login: no signal.
        let u = new_user(&state, &hash, true).await;
        seed_login(&state, &u, Some("IN"), Duration::days(2)).await;
        seed_login(&state, &u, Some("IN"), Duration::minutes(5)).await;
        assert_signed_in(&login(&app, &u, IN_IP, Some(TRUSTED)).await);
        users.push(u);

        // A brand-new account has no history: not inactive, no baseline for a new country,
        // nothing to move from.
        let u = new_user(&state, &hash, true).await;
        assert!(u.last_login.is_none());
        assert_signed_in(&login(&app, &u, US_IP, Some(TRUSTED)).await);
        users.push(u);

        // No fingerprint, no untrusted-device signal. (The user is not on a trusted device, so
        // the existing step still applies, with no reason.)
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.untrusted_device = true),
        )
        .await;
        let u = new_user(&state, &hash, true).await;
        assert_challenge(&login(&app, &u, IN_IP, None).await, None);
        users.push(u);

        restore(&state, &original, &users.iter().collect::<Vec<_>>()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn missing_geoip_never_blocks_a_login() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(false).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| {
                a.new_country = true;
                a.geo_velocity = true;
            }),
        )
        .await;

        let u = new_user(&state, &hash, true).await;
        seed_login(&state, &u, Some("US"), Duration::minutes(10)).await;
        assert_signed_in(&login(&app, &u, IN_IP, Some(TRUSTED)).await);

        // The fixed table answers only for its own addresses: an unknown one has no country.
        let with_geo = state_with_geo(true).await;
        let app = app_for(with_geo.clone()).await;
        assert_signed_in(&login(&app, &u, "192.0.2.77", Some(TRUSTED)).await);

        restore(&state, &original, &[&u]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn without_a_factor_the_login_succeeds_and_the_event_carries_the_reason() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        let mut users = Vec::new();

        let cases = rule_cases(None);
        for Case {
            adaptive,
            country,
            ago,
            ip,
            fp,
            reason,
        } in cases
        {
            set_row(&state, MfaPolicy::PromptOnlyAtSignIn, adaptive).await;
            let user = new_user(&state, &hash, false).await;
            seed_login(&state, &user, country, ago).await;
            let body = login(&app, &user, ip, fp).await;
            // Not blocked: tokens, and the policy's own `mfa_prompt` as before.
            assert!(body["access_token"].is_string(), "{reason}: {body}");
            assert!(body.get("requires_mfa").is_none() && body.get("reason").is_none());
            let events = sign_in_events(&state, &user).await;
            assert_eq!(events.len(), 1, "{reason}");
            assert_eq!(
                events[0].metadata,
                Some(json!({"adaptive_reason": reason})),
                "{reason}"
            );
            users.push(user);
        }

        // No switch on: the event is what it was before, with no metadata.
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            AdaptiveMfa::default(),
        )
        .await;
        let user = new_user(&state, &hash, false).await;
        seed_login(&state, &user, Some("IN"), Duration::days(10)).await;
        assert_signed_in_with_prompt(&login(&app, &user, US_IP, None).await);
        assert_eq!(sign_in_events(&state, &user).await[0].metadata, None);
        users.push(user);

        restore(&state, &original, &users.iter().collect::<Vec<_>>()).await;
    }

    fn assert_signed_in_with_prompt(body: &Value) {
        assert!(body["access_token"].is_string(), "{body}");
        assert_eq!(body["mfa_prompt"], json!(true));
        assert!(body.get("reason").is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_reason_forces_the_alert_email_even_when_alerts_are_off() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let state = test_state().await;
        let mut user = new_user(&state, "x", false).await;
        user.security_alerts.new_device_login = false;
        let event = |adaptive_reason| super::super::login::LoginEvent {
            ip: "192.0.2.5",
            ua: "ua",
            method: lullaby_common::LoginMethod::Password,
            client_id: None,
            app_source: None,
            metadata: None,
            new_account: false,
            adaptive_reason,
            unchallenged: false,
        };
        let fire = super::super::login::fire_login_events_with;
        assert!(!fire(&state, &user, event(None)).await);
        assert!(fire(&state, &user, event(Some(AdaptiveReason::GeoVelocity))).await);
        state.storage.users().delete(user.id).await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn finishing_the_challenge_audits_the_reason_and_records_the_country() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        // `/login/mfa` counts its attempts in the cache.
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;

        let user = new_user(&state, &hash, true).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;
        let body = login(&app, &user, US_IP, Some(TRUSTED)).await;
        assert_challenge(&body, Some("new_country"));
        let token = body["mfa_token"].as_str().unwrap().to_string();

        let code = lullaby_core::TotpService::generate_current(
            user.totp_secret.as_deref().unwrap(),
            &user.email,
            "Lullaby",
        )
        .unwrap();
        let res = request_json_with(
            &app,
            Method::POST,
            "/login/mfa",
            &json!({"mfa_token": token, "code": code}),
            &[("x-real-ip", US_IP)],
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        assert_signed_in(&res.json());

        let events = sign_in_events(&state, &user).await;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].metadata,
            Some(json!({"adaptive_reason": "new_country"}))
        );
        // The reason left with the challenge, and the finished sign-in recorded its country.
        assert!(state
            .storage
            .sessions()
            .get_temp(&format!("{REASON_PREFIX}{token}"))
            .await
            .unwrap()
            .is_none());
        let history = state
            .storage
            .audit()
            .get_user_login_history(user.id, 10)
            .await
            .unwrap();
        assert!(history
            .iter()
            .any(|h| h.ip_address == US_IP && h.country_code.as_deref() == Some("US")));

        restore(&state, &original, &[&user]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_mfa_required_shape_is_unchanged_without_a_signal() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            AdaptiveMfa::default(),
        )
        .await;

        let user = new_user(&state, &hash, true).await;
        let body = login(&app, &user, US_IP, Some(OTHER_DEVICE)).await;
        let mut keys: Vec<&String> = body.as_object().unwrap().keys().collect();
        keys.sort();
        assert_eq!(keys, ["mfa_methods", "mfa_token", "requires_mfa"]);

        restore(&state, &original, &[&user]).await;
    }

    // ── Every first factor ───────────────────────

    /// The sign-in experience row with email magic links on, the policy and the adaptive switches.
    async fn set_row_with_links(state: &AppState, policy: MfaPolicy, adaptive: AdaptiveMfa) {
        let mut exp = state.storage.sign_in_experience().get().await.unwrap();
        exp.mfa.policy = policy;
        exp.mfa.adaptive = adaptive;
        for m in exp.sign_in.iter_mut().filter(|m| m.identifier == "email") {
            m.magic_link = true;
        }
        state
            .storage
            .sign_in_experience()
            .update(&exp, None)
            .await
            .unwrap();
    }

    /// A magic link for `email` redeemed from `ip`: a code-or-link first factor, the one OTP-family
    /// route whose proof a test can mint without an SMS or mail provider.
    pub(crate) async fn redeem_link(
        state: &AppState,
        app: &Router,
        email: &str,
        ip: &str,
    ) -> TestResponse {
        let token = state
            .storage
            .one_time_tokens()
            .create(lullaby_storage::NewOneTimeToken {
                email,
                purpose: lullaby_storage::OneTimeTokenPurpose::SignIn,
                client_id: None,
                app_source: None,
                request_ip: None,
                ttl: std::time::Duration::from_secs(900),
            })
            .await
            .unwrap();
        request_json_with(
            app,
            Method::POST,
            "/magic-link/verify",
            &json!({ "token": token }),
            &[("x-real-ip", ip)],
        )
        .await
    }

    /// The raw body of a TOTP challenge as it was before adaptive MFA touched the OTP family: no
    /// `reason`, fields in the order of `LoginResponse`.
    fn legacy_challenge_body(token: &str) -> String {
        format!(r#"{{"requires_mfa":true,"mfa_token":"{token}","mfa_methods":["totp"]}}"#)
    }

    async fn link_user(state: &AppState, totp: bool) -> User {
        let mut user = User::new(
            format!("adaptive-link-{}@example.invalid", Uuid::new_v4()),
            "not-a-real-hash".to_string(),
        );
        // An account that set up an authenticator app proved its address; one that proved
        // nothing is taken over and stripped by the link (`proven_identifier`).
        user.email_verified = true;
        if totp {
            user.totp_secret = Some(lullaby_core::TotpService::generate_secret().unwrap());
            user.totp_enabled = true;
        }
        state.storage.users().create(&user).await.unwrap();
        user
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn otp_response_shape_is_byte_identical_to_today() {
        // DB-backed (and Redis: the challenge is finished at `/login/mfa`, which counts there).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();

        // Unflagged (every switch off) and flagged (new country on, history elsewhere): the
        // same bytes, because an OTP-family response never gains a `reason`.
        let mut users = Vec::new();
        for flagged in [false, true] {
            let adaptive = if flagged {
                on(|a| a.new_country = true)
            } else {
                AdaptiveMfa::default()
            };
            set_row_with_links(&state, MfaPolicy::PromptOnlyAtSignIn, adaptive).await;
            let user = link_user(&state, true).await;
            seed_login(&state, &user, Some("IN"), Duration::days(3)).await;
            let res = redeem_link(&state, &app, &user.email, US_IP).await;
            assert_eq!(res.status, StatusCode::OK, "{}", res.text());
            let token = res.json()["mfa_token"].as_str().unwrap().to_string();
            assert_eq!(
                res.text(),
                legacy_challenge_body(&token),
                "flagged={flagged}"
            );
            users.push(user);
        }
        restore(&state, &original, &users.iter().collect::<Vec<_>>()).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_link_from_a_new_country_carries_adaptive_reason_in_audit_for_a_totp_user() {
        // DB-backed (and Redis, for `/login/mfa`).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row_with_links(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;
        let user = link_user(&state, true).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;

        let res = redeem_link(&state, &app, &user.email, US_IP).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let token = res.json()["mfa_token"].as_str().unwrap().to_string();
        let code = lullaby_core::TotpService::generate_current(
            user.totp_secret.as_deref().unwrap(),
            &user.email,
            "Lullaby",
        )
        .unwrap();
        let res = request_json_with(
            &app,
            Method::POST,
            "/login/mfa",
            &json!({"mfa_token": token, "code": code}),
            &[("x-real-ip", US_IP)],
        )
        .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let events = sign_in_events(&state, &user).await;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].metadata,
            Some(json!({"adaptive_reason": "new_country"}))
        );
        restore(&state, &original, &[&user]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn phone_only_user_is_not_blocked_but_audit_has_adaptive_reason() {
        // DB-backed. A person with no second factor is never blocked by a heuristic.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row_with_links(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;
        let user = link_user(&state, false).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;

        let res = redeem_link(&state, &app, &user.email, US_IP).await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.text());
        let body = res.json();
        assert!(body["access_token"].is_string(), "{body}");
        assert!(body.get("requires_mfa").is_none() && body.get("reason").is_none());
        let events = sign_in_events(&state, &user).await;
        assert_eq!(events.len(), 1);
        assert_eq!(
            events[0].metadata.as_ref().unwrap()["adaptive_reason"],
            "new_country"
        );
        restore(&state, &original, &[&user]).await;
    }

    /// Four distinct addresses fail against `user`: S2 at its soft level.
    /// Four failed second factors against `user`, from four addresses. S2 counts in fixed
    /// one-hour windows, so a test that records near the end of one would read an empty count
    /// from the next: start in a fresh window when less than half a minute is left.
    async fn spread_failures(state: &AppState, user: &User) {
        let left = crate::protection::window_left();
        if left < 30 {
            tokio::time::sleep(std::time::Duration::from_secs(left + 1)).await;
        }
        for host in 0..4u8 {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert(
                crate::client_ip::CLIENT_IP_HEADER,
                format!("198.51.100.{}", 100 + host).parse().unwrap(),
            );
            headers.insert(
                crate::client_ip::CLIENT_IP_SOURCE_HEADER,
                "edge".parse().unwrap(),
            );
            let ctx = crate::protection::Ctx::new(state, &headers, None);
            crate::protection::second_factor_failed(
                state,
                &ctx,
                crate::protection::Who::Account(user.id),
                false,
            )
            .await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recent_failures_forces_totp_even_on_a_trusted_device() {
        // DB-backed and Redis (the S2 counter).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            AdaptiveMfa::default(),
        )
        .await;
        let hash = password_hash().await;
        let user = new_user(&state, &hash, true).await;

        // Control: with no spread of failures the trusted device skips the step.
        assert_signed_in(&login(&app, &user, IN_IP, Some(TRUSTED)).await);
        spread_failures(&state, &user).await;
        let body = login(&app, &user, IN_IP, Some(TRUSTED)).await;
        assert_challenge(&body, Some("recent_failures"));
        restore(&state, &original, &[&user]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn recent_failures_applies_under_no_prompt() {
        // DB-backed and Redis. `no_prompt` is about enrolment prompts: it switches the four
        // configurable rules off, not the two security reasons.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row(&state, MfaPolicy::NoPrompt, on(|a| a.new_country = true)).await;
        let hash = password_hash().await;
        let user = new_user(&state, &hash, true).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;
        // `no_prompt` keeps the four rules off: a new country on a trusted device is not asked.
        assert_signed_in(&login(&app, &user, US_IP, Some(TRUSTED)).await);
        spread_failures(&state, &user).await;
        assert_challenge(
            &login(&app, &user, US_IP, Some(TRUSTED)).await,
            Some("recent_failures"),
        );
        restore(&state, &original, &[&user]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn no_switch_on_still_evaluates_the_two_security_reasons() {
        // DB-backed and Redis (S2).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let mut state = state_with_geo(true).await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        // The history would trip new_country if its switch were on; it is not.
        let user = new_user(&state, &hash, false).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;
        let ctx = |breached: bool| SignInContext {
            ip: US_IP.to_string(),
            device_fingerprint: None,
            first_factor: lullaby_common::amr::method::PASSWORD,
            password_breached: breached,
        };

        for policy in [MfaPolicy::PromptOnlyAtSignIn, MfaPolicy::NoPrompt] {
            set_row(&state, policy, AdaptiveMfa::default()).await;
            assert_eq!(adaptive_reason(&state, &user, &ctx(false)).await, None);
            assert_eq!(
                adaptive_reason(&state, &user, &ctx(true)).await,
                Some(AdaptiveReason::PasswordBreached),
                "{policy:?}"
            );
        }
        // Failures from several addresses: the second reason, and a breach still comes first.
        spread_failures(&state, &user).await;
        for policy in [MfaPolicy::PromptOnlyAtSignIn, MfaPolicy::NoPrompt] {
            set_row(&state, policy, AdaptiveMfa::default()).await;
            assert_eq!(
                adaptive_reason(&state, &user, &ctx(false)).await,
                Some(AdaptiveReason::RecentFailures),
                "{policy:?}"
            );
            assert_eq!(
                adaptive_reason(&state, &user, &ctx(true)).await,
                Some(AdaptiveReason::PasswordBreached)
            );
        }
        restore(&state, &original, &[&user]).await;
    }

    // ── The alert for a flag with no challenge ───

    /// A state with GeoIP and a mail provider stub, for the tests that count e-mails.
    async fn state_with_geo_and_mail() -> (AppState, crate::handlers::security_alert_tests::Mail) {
        let (base, mail) = crate::handlers::security_alert_tests::mail_stub().await;
        let mut state =
            test_state_with(crate::handlers::security_alert_tests::mail_config(base)).await;
        state.geoip = Arc::new(GeoIpResolver::with_fixed([(IN_IP, "IN"), (US_IP, "US")]));
        (state, mail)
    }

    async fn flagged_events(state: &AppState, user: &User) -> Vec<StoredAuditEvent> {
        state
            .storage
            .audit()
            .list_events(&lullaby_storage::audit::AuditEventFilter {
                key_prefix: Some("Security.SignIn.Flagged".to_string()),
                target_id: Some(user.id.to_string()),
                limit: 20,
                ..Default::default()
            })
            .await
            .unwrap()
            .events
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn adaptive_signal_sends_no_second_email_on_password_paths() {
        // DB-backed. A password sign-in that a rule flagged already e-mails the holder (the
        // new-sign-in notice), so the alert adds the event and no second e-mail.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let (state, mail) = state_with_geo_and_mail().await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;
        let hash = password_hash().await;
        let user = new_user(&state, &hash, false).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;

        assert_signed_in_with_prompt(&login(&app, &user, US_IP, None).await);
        assert_eq!(flagged_events(&state, &user).await.len(), 1);
        assert_eq!(mail.wait_for(&user.email, 1).await, 1);
        tokio::time::sleep(std::time::Duration::from_millis(700)).await;
        let sent = mail.to(&user.email);
        assert_eq!(sent.len(), 1, "one e-mail, not two: {sent:?}");
        assert!(
            !sent[0]
                .to_string()
                .contains("A security change on your Lullaby account"),
            "the existing new-sign-in notice, not the alert: {}",
            sent[0]
        );
        restore(&state, &original, &[&user]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_flagged_link_sign_in_without_a_factor_raises_adaptive_signal_and_a_challenged_one_does_not(
    ) {
        // DB-backed (and Redis for the challenge).
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let (mut state, _mail) = state_with_geo_and_mail().await;
        let Some(_redis) = crate::test_support::give_redis(&mut state).await else {
            return;
        };
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        set_row_with_links(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;

        // No factor: not blocked, and the holder's alert event is written.
        let plain = link_user(&state, false).await;
        seed_login(&state, &plain, Some("IN"), Duration::days(3)).await;
        let res = redeem_link(&state, &app, &plain.email, US_IP).await;
        assert!(res.json()["access_token"].is_string(), "{}", res.text());
        assert_eq!(flagged_events(&state, &plain).await.len(), 1);
        assert_eq!(
            flagged_events(&state, &plain).await[0].metadata,
            Some(json!({"alert": "adaptive_signal", "user_id": plain.id.to_string()}))
        );

        // An authenticator app: the challenge is the answer, so no alert.
        let guarded = link_user(&state, true).await;
        seed_login(&state, &guarded, Some("IN"), Duration::days(3)).await;
        let res = redeem_link(&state, &app, &guarded.email, US_IP).await;
        assert_eq!(res.json()["requires_mfa"], json!(true), "{}", res.text());
        assert!(flagged_events(&state, &guarded).await.is_empty());
        restore(&state, &original, &[&plain, &guarded]).await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn phone_password_login_gets_the_same_signal() {
        // DB-backed.
        if test_database_url().is_none() {
            return;
        }
        let _row = ROW_LOCK.lock().await;
        let state = state_with_geo(true).await;
        let app = app_for(state.clone()).await;
        let original = state.storage.sign_in_experience().get().await.unwrap();
        let hash = password_hash().await;
        let user = new_user(&state, &hash, true).await;
        seed_login(&state, &user, Some("IN"), Duration::days(3)).await;
        let phone_login = |ip: &'static str| {
            let body = json!({
                "phone": user.phone, "password": PASSWORD, "device_fingerprint": TRUSTED
            });
            let app = app.clone();
            async move {
                let res = request_json_with(
                    &app,
                    Method::POST,
                    "/login/phone",
                    &body,
                    &[("x-real-ip", ip)],
                )
                .await;
                assert_eq!(res.status, StatusCode::OK, "{}", res.text());
                res.json()
            }
        };

        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            on(|a| a.new_country = true),
        )
        .await;
        assert_challenge(&phone_login(US_IP).await, Some("new_country"));
        // Home country on a trusted device: skipped, as before.
        assert!(phone_login(IN_IP).await["access_token"].is_string());

        set_row(
            &state,
            MfaPolicy::PromptOnlyAtSignIn,
            AdaptiveMfa::default(),
        )
        .await;
        assert!(phone_login(US_IP).await["access_token"].is_string());

        restore(&state, &original, &[&user]).await;
    }
}
