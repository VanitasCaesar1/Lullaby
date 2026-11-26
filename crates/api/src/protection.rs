//! Wave 6 protection: the keyed hashes behind every counter (`docs/designs/protection-wave6.md`,
//! Terms and D15).
//!
//! A counter key or set member is `HMAC-SHA-256(PROTECTION_KEY, domain || 0x00 || value)`
//! truncated to 16 hex characters, so a stolen cache or log cannot be brute-forced back to an
//! IPv4 address or an Indian phone number, and the same value hashed as an address, a device and
//! an account gives three unrelated keys. Raw values never go into a cache key or a log.
//!
//! The thresholds and the decision are in `treato_common::protection`; this file holds what needs
//! a crypto crate (the common crate has neither `hmac` nor `ipnet`) and the counters.
//!
//! **Counters** live in the cache in fixed one-hour windows (`prot:<kind>:<key>:<window>`), keyed
//! by the keyed hashes above. **The pre-check** reads them before a credential is checked, waits
//! when a level says so, and hands back a [`Pre`]; a route that then finds the credential wrong
//! asks `pre.refusal(false)` whether to answer 429, and one that finds it right never does (D9).
//! **The recorders** ([`password_failed`], [`second_factor_failed`], [`code_failed`],
//! [`password_correct`]) write the counters after the check. Every cache error fails open (D7):
//! the lockout book in Postgres is the first line, these are the second.

use std::net::IpAddr;
use std::time::Duration;

use axum::http::HeaderMap;
use hmac::{Hmac, Mac};
use ipnet::Ipv6Net;
use rand::{rngs::OsRng, RngCore};
use sha2::Sha256;
use treato_common::audit::{key as audit_key, AuditActor, AuditEvent};
use treato_common::config::PROTECTION_KEY_MIN_BYTES;
use treato_common::protection::{
    self as rules, Caller, Decision, Level, Levels, Signal, Surface, DELAY_MS, MAX_DELAYED,
    SET_CAP, WINDOW_SECS,
};
use uuid::Uuid;

use crate::handlers::security_alert::AlertKind;
use crate::{client_ip, AppState};

type HmacSha256 = Hmac<Sha256>;

/// Hex characters kept from the MAC: 64 bits, enough to keep counters apart, too few to be a
/// useful fingerprint of anything.
const KEY_HEX_LEN: usize = 16;

/// Prefix lengths of a "client" on IPv6: one subscriber gets a /64, so a person who rotates
/// within it is still one client.
const IPV6_CLIENT_PREFIX: u8 = 64;

/// The server key behind every protection key. Never printed, never serialised.
pub struct ProtectionKey {
    key: Vec<u8>,
}

impl std::fmt::Debug for ProtectionKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ProtectionKey(<redacted>)")
    }
}

impl ProtectionKey {
    /// A key from configured bytes (`PROTECTION_KEY`, at least 32 bytes).
    pub fn from_bytes(key: Vec<u8>) -> Result<Self, String> {
        if key.len() < PROTECTION_KEY_MIN_BYTES {
            return Err(format!(
                "PROTECTION_KEY is too short: it needs at least {PROTECTION_KEY_MIN_BYTES} bytes"
            ));
        }
        Ok(Self { key })
    }

    /// A random key for this process, for a run without `PROTECTION_KEY` (dev, tests; production
    /// refuses to boot without it). Counters keyed by it do not survive a restart.
    pub fn random() -> Self {
        let mut key = vec![0u8; PROTECTION_KEY_MIN_BYTES];
        OsRng.fill_bytes(&mut key);
        Self { key }
    }

    fn mac(&self, domain: &str, value: &str) -> String {
        // HMAC accepts a key of any length, so this cannot fail; an empty tag would only make
        // every key equal, which the tests catch, rather than panic a request.
        let Ok(mut mac) = HmacSha256::new_from_slice(&self.key) else {
            return String::new();
        };
        mac.update(domain.as_bytes());
        mac.update(&[0]);
        mac.update(value.as_bytes());
        let tag = mac.finalize().into_bytes();
        let mut hex = String::with_capacity(KEY_HEX_LEN);
        for byte in tag.iter().take(KEY_HEX_LEN / 2) {
            hex.push_str(&format!("{byte:02x}"));
        }
        hex
    }

    /// The IP key of a client address. IPv6 is reduced to its /64 and an IPv4-mapped IPv6 address
    /// is read as the IPv4 address it carries, so one client has one key.
    pub fn ip_key(&self, ip: IpAddr) -> String {
        self.mac("ip", &client_network(ip))
    }

    /// The device key of a client-sent fingerprint (`device_fingerprint` or
    /// `X-Device-Fingerprint`). `None` for a blank fingerprint: a client that sends nothing has no
    /// device signal, and none is invented from the user agent.
    pub fn device_key(&self, fingerprint: &str) -> Option<String> {
        let fingerprint = fingerprint.trim();
        (!fingerprint.is_empty()).then(|| self.mac("device", fingerprint))
    }

    /// The cache key of the "this password is not in a breach" memo for an account: the account
    /// and 8 hex characters of the MAC of its stored password hash, so a password change makes a
    /// new key and the old memo is never read again.
    pub fn breach_memo_key(&self, user_id: Uuid, password_hash: &str) -> String {
        let tag = self.mac("breach", password_hash);
        format!("breach_ok:{user_id}:{}", &tag[..tag.len().min(8)])
    }

    /// The key of an IdP identity in one organization: what `sso_idp_sessions` stores in place of
    /// the NameID (64 bits of the HMAC, like every key here: within one organization's NameIDs a
    /// collision needs about 2^32 of them and would end one more same-organization person's
    /// bound sessions). The organization is part of the input, so one hash means one identity
    /// at one organization. Rotating `PROTECTION_KEY` orphans every stored row (design C.7).
    pub fn idp_session_key(&self, org_id: Uuid, name_id: &str) -> String {
        self.mac("idp_session", &format!("{org_id}\u{0}{name_id}"))
    }

    /// The account key of an identifier (an email, a phone number or a username), normalised so
    /// the spellings of one identifier agree. Used for unknown identifiers, so they count like
    /// known ones (D8).
    pub fn account_key(&self, identifier: &str) -> String {
        self.mac("account", &normalise_identifier(identifier))
    }
}

/// The address a client is counted as: IPv4 as is, IPv6 as its /64 network.
fn client_network(ip: IpAddr) -> String {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.to_string(),
        IpAddr::V6(v6) => {
            let net = Ipv6Net::new(v6, IPV6_CLIENT_PREFIX)
                .map(|n| n.trunc().network())
                .unwrap_or(std::net::Ipv6Addr::UNSPECIFIED);
            format!("{net}/{IPV6_CLIENT_PREFIX}")
        }
    }
}

/// One spelling per identifier: an email is lowercased and trimmed; a phone number keeps its
/// digits behind a leading `+` (as the user store does); anything else (a directory username) is
/// lowercased and trimmed.
fn normalise_identifier(identifier: &str) -> String {
    let trimmed = identifier.trim();
    if trimmed.contains('@') {
        return trimmed.to_lowercase();
    }
    let digits: String = trimmed.chars().filter(char::is_ascii_digit).collect();
    let looks_like_phone = !digits.is_empty()
        && trimmed
            .chars()
            .all(|c| c.is_ascii_digit() || matches!(c, '+' | ' ' | '-' | '(' | ')' | '.'));
    if looks_like_phone {
        format!("+{digits}")
    } else {
        trimmed.to_lowercase()
    }
}

// ── Counters, the pre-check and the recorders ───────────────────────

/// Counters live two windows, so a read just after the boundary still sees the old one.
const COUNTER_TTL_SECS: u64 = 2 * WINDOW_SECS;

/// Nobody who reaches a pre-check can show a widget here: the sends that read S4 already demand
/// a token from every widget-capable caller, so a soft level only has the wait left to add.
const NO_WIDGET: Caller = Caller {
    widget_capable: false,
};

/// Header a client may send its device fingerprint in when the body has no field for it (read by
/// the session-binding middleware as well).
const DEVICE_FINGERPRINT_HEADER: &str = "x-device-fingerprint";

/// The fixed window now: seconds since the epoch over [`WINDOW_SECS`].
pub(crate) fn window_index() -> u64 {
    now_secs() / WINDOW_SECS
}

/// Seconds until the current window ends (at least 1): the `Retry-After` of a refusal.
fn window_left() -> u64 {
    (WINDOW_SECS - now_secs() % WINDOW_SECS).max(1)
}

fn now_secs() -> u64 {
    chrono::Utc::now().timestamp().max(0) as u64
}

/// `prot:<kind>:<key>:<window>`. `key` is a keyed hash or an account id, never a raw value.
pub(crate) fn counter_key(kind: &str, key: &str, window: u64) -> String {
    format!("prot:{kind}:{key}:{window}")
}

/// Who a request is, as far as the counters can tell: the keys of its address and its device.
/// An address that names a server (`client_ip::IpSource`) has no key, and a client that sent no
/// fingerprint has no device key.
pub struct Ctx {
    ip_key: Option<String>,
    device_key: Option<String>,
}

impl Ctx {
    /// From the request headers the client-address middleware wrote, and the fingerprint the body
    /// carried (`device_fingerprint`), falling back to `X-Device-Fingerprint`.
    pub fn new(state: &AppState, headers: &HeaderMap, fingerprint: Option<&str>) -> Self {
        let ip_key = client_ip::source_from_headers(headers)
            .is_attributed()
            .then(|| client_ip::from_headers(headers).parse::<IpAddr>().ok())
            .flatten()
            .map(|ip| state.protection_key.ip_key(ip));
        let fingerprint = fingerprint
            .map(str::trim)
            .filter(|f| !f.is_empty())
            .or_else(|| {
                headers
                    .get(DEVICE_FINGERPRINT_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .map(str::trim)
                    .filter(|f| !f.is_empty())
            });
        let device_key = fingerprint.and_then(|f| state.protection_key.device_key(f));
        Self { ip_key, device_key }
    }

    /// The address key, `None` for an unattributed address.
    pub fn ip_key(&self) -> Option<&str> {
        self.ip_key.as_deref()
    }

    /// The device key, `None` when the client sent no fingerprint.
    pub fn device_key(&self) -> Option<&str> {
        self.device_key.as_deref()
    }
}

/// The account a check was about: its id when the route had resolved one, otherwise the
/// identifier the caller typed (an unknown one counts like a known one, D8).
#[derive(Debug, Clone, Copy)]
pub enum Who<'a> {
    Account(Uuid),
    Identifier(&'a str),
}

impl Who<'_> {
    /// The `<acct>` of the counters: the account id, or the account key of the identifier.
    fn member(&self, state: &AppState) -> String {
        match self {
            Who::Account(id) => id.to_string(),
            Who::Identifier(identifier) => state.protection_key.account_key(identifier),
        }
    }
}

/// What the pre-check decided for one request, to be asked again once the credential is checked.
#[derive(Debug, Clone, Copy)]
pub struct Pre {
    decision: Decision,
    retry_after: u64,
}

impl Pre {
    /// What was decided: the captcha gate of a free start route acts on it
    /// (`require_captcha_if_risky`); the others ask [`Pre::refusal`].
    pub fn decision(&self) -> Decision {
        self.decision
    }

    /// `Some(seconds to wait)` when the request must be answered 429: only a failing credential
    /// at the hard level. A correct one never is (D9).
    pub fn refusal(&self, credential_correct: bool) -> Option<u64> {
        self.decision
            .refuses(credential_correct)
            .then_some(self.retry_after)
    }
}

/// Read the signals a `surface` reads, wait when a level says so, and return the decision.
/// Cache errors fail open: no level, no wait.
pub async fn precheck(state: &AppState, ctx: &Ctx, surface: Surface) -> Pre {
    let window = window_index();
    let mut levels = Levels::default();
    if surface == Surface::Password {
        if let Some(ip) = ctx.ip_key() {
            levels.ip = read_spread(
                state,
                ("ip_acct", "ip_fail", "ip_ok"),
                ip,
                window,
                rules::ip_level,
            )
            .await;
        }
    }
    if matches!(surface, Surface::Password | Surface::SecondFactor) {
        if let Some(device) = ctx.device_key() {
            levels.device = read_spread(
                state,
                ("dev_acct", "dev_fail", "dev_ok"),
                device,
                window,
                rules::device_level,
            )
            .await;
        }
    }
    let decision = rules::decide(surface, levels, NO_WIDGET);
    let (signal, level) = if levels.ip >= levels.device {
        (Signal::IpSpread, levels.ip)
    } else {
        (Signal::DeviceSpread, levels.device)
    };
    settle(state, surface, decision, signal, level).await
}

/// The pre-check of a message send (an OTP, a reset or a recovery code): reads S4 for the
/// account. A soft level makes the send wait; it never refuses one.
pub async fn precheck_send(state: &AppState, who: Who<'_>) -> Pre {
    let wrong_codes = count(state, "otp_fail", &who.member(state), window_index()).await;
    let levels = Levels {
        otp: rules::otp_level(wrong_codes),
        ..Levels::default()
    };
    let decision = rules::decide(Surface::MessageSend, levels, NO_WIDGET);
    settle(
        state,
        Surface::MessageSend,
        decision,
        Signal::OtpGuessing,
        levels.otp,
    )
    .await
}

/// The pre-check of `/identify` and `/recovery/initiate` (S6): counts `identifier` among the
/// distinct identifiers this client has asked about this hour, and decides from the count. A
/// widget-capable caller past the level is `Challenge` (the route then demands a captcha token);
/// anyone else only waits. Never a refusal. Unlike the other signals this one records what the
/// request does, since these routes never fail. An unattributed address has no key: no count.
pub async fn precheck_identify(
    state: &AppState,
    ctx: &Ctx,
    identifier: &str,
    widget_capable: bool,
) -> Pre {
    let mut levels = Levels::default();
    if let Some(ip) = ctx.ip_key() {
        let key = counter_key("id_ident", ip, window_index());
        let member = state.protection_key.account_key(identifier);
        match state
            .cache
            .distinct_add(&key, &member, COUNTER_TTL_SECS, SET_CAP)
            .await
        {
            Ok(size) => levels.identify = rules::identify_level(size.unwrap_or(0)),
            Err(e) => tracing::warn!(
                counter = "id_ident",
                "Protection counter write failed: {}",
                e
            ),
        }
    }
    let decision = rules::decide(Surface::RiskGatedStart, levels, Caller { widget_capable });
    settle(
        state,
        Surface::RiskGatedStart,
        decision,
        Signal::IdentifySpread,
        levels.identify,
    )
    .await
}

/// S2 for one account: how many distinct addresses failed against it this window. At `Soft` the
/// account is under a spread attack: adaptive MFA reads it as `recent_failures`. Fails open (no
/// cache, no level).
pub async fn account_level(state: &AppState, user_id: Uuid) -> Level {
    rules::account_level(card(state, "acct_ips", &user_id.to_string(), window_index()).await)
}

/// Writes the audit event for a decision above allow and waits when the decision says so.
async fn settle(
    state: &AppState,
    surface: Surface,
    decision: Decision,
    signal: Signal,
    level: Level,
) -> Pre {
    if decision != Decision::Allow {
        audit_trip(state, surface, signal, level).await;
    }
    if decision.delays() {
        wait().await;
    }
    Pre {
        decision,
        retry_after: window_left(),
    }
}

/// `Security.Signal.Tripped`: the signal, its level and the surface. No address, identifier or
/// count, and no account (the pre-check runs before the account is known). A failed write is
/// logged and never changes the decision.
async fn audit_trip(state: &AppState, surface: Surface, signal: Signal, level: Level) {
    tracing::warn!(
        signal = signal.as_str(),
        level = level.as_str(),
        surface = surface.as_str(),
        "Protection signal tripped"
    );
    let event = AuditEvent::new(audit_key::SECURITY_SIGNAL_TRIPPED)
        .actor(AuditActor::system(surface.as_str()))
        .metadata(serde_json::json!({
            "signal": signal.as_str(),
            "level": level.as_str(),
            "surface": surface.as_str(),
        }));
    if let Err(e) = state.storage.audit().record_event(&event).await {
        tracing::error!("Failed to record Security.Signal.Tripped: {}", e);
    }
}

/// Requests waiting at once. Past [`MAX_DELAYED`] the wait is skipped, never the request refused
/// (T15): a queue is not worth refusing a correct sign-in.
static DELAY_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(MAX_DELAYED);

async fn wait() {
    if let Ok(slot) = DELAY_SLOTS.try_acquire() {
        tokio::time::sleep(delay()).await;
        drop(slot);
    }
}

/// The wait of a tripped request; short in tests so a spray does not take a minute.
fn delay() -> Duration {
    if cfg!(test) {
        Duration::from_millis(25)
    } else {
        Duration::from_millis(DELAY_MS)
    }
}

// ── Operator signals: S5 (platform-wide rises) and S7 (the SMS budget) ─────────────────────────

/// Seconds the S7 hourly counters live: the alert level reads the previous day's 24 buckets.
const SMS_COUNTER_TTL_SECS: u64 = 2 * 86_400;

/// The five-minute bucket now: the unit of S5.
pub(crate) fn s5_bucket() -> u64 {
    now_secs() / treato_common::protection::S5_BUCKET_SECS
}

/// The hour now, the unit of the SMS budget.
pub(crate) fn sms_hour() -> u64 {
    now_secs() / 3600
}

/// `prot:<kind>:<bucket>`: a platform-wide counter (`glob_fail`, `glob_send`, `glob_sms`). No
/// account, address or identifier is in it.
pub(crate) fn glob_key(kind: &str, bucket: u64) -> String {
    format!("prot:{kind}:{bucket}")
}

/// What a message send is, for S5 and the SMS budget (design Item 3, S7 and D18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Send {
    /// An e-mail code, a magic link or an e-mail reset or recovery code: counted by S5 only.
    Email,
    /// An SMS sign-in code (`/otp/send`, `/phone/otp/request`, the Health challenge): counted by
    /// the budget, and delayed (never refused) at the ceiling.
    SignInSms,
    /// The SMS of a password reset: counted, and refused at the ceiling by the route.
    ResetSms,
    /// The SMS of an account recovery: counted, and refused at the ceiling by the route.
    RecoverySms,
}

/// Counts a failed credential check or a send in the five-minute bucket and raises the operator
/// alert when the bucket passes [`rules::spike_threshold`] of the previous hour. Fails open.
async fn count_platform(state: &AppState, kind: &str, signal: &str) {
    let bucket = s5_bucket();
    let count = match state
        .cache
        .incr_with_ttl(&glob_key(kind, bucket), COUNTER_TTL_SECS)
        .await
    {
        Ok(Some(count)) => count,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
            return;
        }
    };
    // Under the floor there is nothing to compare with the history: skip the twelve reads.
    if count <= rules::S5_FLOOR {
        return;
    }
    let previous = previous_buckets(state, kind, bucket, 12).await;
    if count > rules::spike_threshold(&previous) {
        raise_operator(state, AlertKind::SigninSpike, signal).await;
    }
}

/// The `n` buckets of `kind` before `bucket` (0 for an absent one).
async fn previous_buckets(state: &AppState, kind: &str, bucket: u64, n: u64) -> Vec<u64> {
    let reads = (1..=n.min(bucket)).map(|back| async move {
        state
            .cache
            .get_count(&glob_key(kind, bucket - back))
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
    });
    futures_util::future::join_all(reads).await
}

async fn raise_operator(state: &AppState, kind: AlertKind, signal: &str) {
    crate::handlers::security_alert::raise(
        state,
        &HeaderMap::new(),
        crate::handlers::security_alert::Alert {
            kind,
            scope: crate::handlers::security_alert::Scope::Operators,
            user_id: None,
            method: None,
            email: true,
            extra: Some(serde_json::json!({ "signal": signal })),
            actor: None,
        },
    )
    .await;
}

/// Counts one send. Every send feeds S5; an SMS also feeds the hourly budget, which raises the
/// operator alert past its level and, past the hard ceiling, makes a sign-in send wait (the reset
/// and recovery routes refuse on [`sms_ceiling`] before they get here). Fails open.
pub async fn count_send(state: &AppState, send: Send) {
    count_platform(state, "glob_send", "sends").await;
    if send == Send::Email {
        return;
    }
    let hour = sms_hour();
    let count = match state
        .cache
        .incr_with_ttl(&glob_key("glob_sms", hour), SMS_COUNTER_TTL_SECS)
        .await
    {
        Ok(Some(count)) => count,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(
                counter = "glob_sms",
                "Protection counter write failed: {}",
                e
            );
            return;
        }
    };
    if count > rules::SMS_ALERT_FLOOR && count > sms_alert_level(state).await {
        raise_operator(state, AlertKind::SmsBudget, "sms").await;
    }
    if send == Send::SignInSms && count >= rules::SMS_HARD_CEILING {
        // A bot must not be able to lock every phone-only person out of signing in: wait, never
        // refuse.
        wait().await;
    }
}

/// The SMS count above which the operators are told: the larger of the floor and five times the
/// median of the previous day's hourly buckets.
pub(crate) async fn sms_alert_level(state: &AppState) -> u64 {
    let hour = sms_hour();
    let reads = (1..=24u64.min(hour)).map(|back| async move {
        state
            .cache
            .get_count(&glob_key("glob_sms", hour - back))
            .await
            .ok()
            .flatten()
            .unwrap_or(0)
    });
    let previous = futures_util::future::join_all(reads).await;
    rules::sms_alert_threshold(&previous)
}

/// `Some(seconds until the hour ends)` when this hour's SMS sends have reached the hard ceiling:
/// the password-reset and recovery routes answer 429 with that `Retry-After`. `None` below it and
/// when the cache cannot say (fail open).
pub async fn sms_ceiling(state: &AppState) -> Option<u64> {
    let count = match state
        .cache
        .get_count(&glob_key("glob_sms", sms_hour()))
        .await
    {
        Ok(count) => count.unwrap_or(0),
        Err(e) => {
            tracing::warn!(
                counter = "glob_sms",
                "Protection counter read failed: {}",
                e
            );
            return None;
        }
    };
    (count >= rules::SMS_HARD_CEILING).then(|| (3600 - now_secs() % 3600).max(1))
}

/// The answer of a reset or recovery SMS route at the hard ceiling: `429` with `Retry-After` and
/// the usual `{"error"}` body. It depends on this hour's platform-wide count only, so it tells
/// nothing about any account.
pub fn ceiling_refusal(retry_after: u64) -> axum::response::Response {
    use axum::response::IntoResponse;
    (
        axum::http::StatusCode::TOO_MANY_REQUESTS,
        [(axum::http::header::RETRY_AFTER, retry_after.to_string())],
        axum::Json(serde_json::json!({ "error": "Too many requests. Try again later." })),
    )
        .into_response()
}

/// A wrong password, or an unknown identifier: S1 and S3 count the account and the failure, S2
/// counts the address against the account.
pub async fn password_failed(state: &AppState, ctx: &Ctx, who: Who<'_>) {
    let window = window_index();
    let member = who.member(state);
    let (_, _, spread) = tokio::join!(
        note_spread(state, ("ip_acct", "ip_fail"), ctx.ip_key(), &member, window),
        note_spread(
            state,
            ("dev_acct", "dev_fail"),
            ctx.device_key(),
            &member,
            window
        ),
        note_account_spread(state, ctx, &member, window),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// A wrong second factor. S1 counts it only when the challenge began with a password (a stranger
/// can start those); S2 counts every one.
pub async fn second_factor_failed(state: &AppState, ctx: &Ctx, who: Who<'_>, password_first: bool) {
    let window = window_index();
    let member = who.member(state);
    let ip = ctx.ip_key().filter(|_| password_first);
    let (_, spread) = tokio::join!(
        note_spread(state, ("ip_acct", "ip_fail"), ip, &member, window),
        note_account_spread(state, ctx, &member, window),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// A wrong code at a code-verify route. S2 and S4 only: never S1, so a crowd typing codes behind
/// one address cannot trip the address signal.
pub async fn code_failed(state: &AppState, ctx: &Ctx, who: Who<'_>) {
    let window = window_index();
    let member = who.member(state);
    let (spread, _) = tokio::join!(
        note_account_spread(state, ctx, &member, window),
        bump(state, "otp_fail", &member, window),
    );
    alert_on_spread(state, who, spread).await;
    count_platform(state, "glob_fail", "failures").await;
}

/// S2 at soft for a known account: the holder is told (`many_ips_failed`, once an hour: the alert
/// de-duplicates, so every failure past the threshold may ask). An unknown identifier has no
/// holder to tell.
async fn alert_on_spread(state: &AppState, who: Who<'_>, distinct_addresses: u64) {
    if let Who::Account(user_id) = who {
        if rules::account_level(distinct_addresses) >= Level::Soft {
            crate::handlers::security_alert::raise_account(
                state,
                None,
                crate::handlers::security_alert::AlertKind::ManyIpsFailed,
                user_id,
                true,
            )
            .await;
        }
    }
}

/// A correct password: the successes the hard level's ratio compares the failures with.
pub async fn password_correct(state: &AppState, ctx: &Ctx) {
    let window = window_index();
    tokio::join!(
        async {
            if let Some(ip) = ctx.ip_key() {
                bump(state, "ip_ok", ip, window).await;
            }
        },
        async {
            if let Some(device) = ctx.device_key() {
                bump(state, "dev_ok", device, window).await;
            }
        },
    );
}

async fn note_spread(
    state: &AppState,
    (accounts, failures): (&str, &str),
    key: Option<&str>,
    member: &str,
    window: u64,
) {
    let Some(key) = key else { return };
    tokio::join!(
        add(state, accounts, key, member, window),
        bump(state, failures, key, window),
    );
}

/// S2: the address counted against the account. Returns how many distinct addresses have failed
/// against it this window (0 when this request has no address key or the cache is down).
async fn note_account_spread(state: &AppState, ctx: &Ctx, member: &str, window: u64) -> u64 {
    match ctx.ip_key() {
        Some(ip) => add(state, "acct_ips", member, ip, window).await,
        None => 0,
    }
}

async fn read_spread(
    state: &AppState,
    (accounts, failures, successes): (&str, &str, &str),
    key: &str,
    window: u64,
    level: fn(u64, u64, u64) -> Level,
) -> Level {
    let (distinct, failed, ok) = tokio::join!(
        card(state, accounts, key, window),
        count(state, failures, key, window),
        count(state, successes, key, window),
    );
    level(distinct, failed, ok)
}

/// Adds `member` to the capped set `<kind>:<key>` and returns the set's size afterwards (0 when
/// the cache is down or errors). Fails open.
async fn add(state: &AppState, kind: &str, key: &str, member: &str, window: u64) -> u64 {
    let cache_key = counter_key(kind, key, window);
    match state
        .cache
        .distinct_add(&cache_key, member, COUNTER_TTL_SECS, SET_CAP)
        .await
    {
        Ok(size) => size.unwrap_or(0),
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
            0
        }
    }
}

/// Counts one more on `<kind>:<key>`. Fails open.
async fn bump(state: &AppState, kind: &str, key: &str, window: u64) {
    if let Err(e) = state
        .cache
        .incr_with_ttl(&counter_key(kind, key, window), COUNTER_TTL_SECS)
        .await
    {
        tracing::warn!(counter = kind, "Protection counter write failed: {}", e);
    }
}

/// Size of the set `<kind>:<key>`; 0 when absent, unreachable or erroring (fail open).
async fn card(state: &AppState, kind: &str, key: &str, window: u64) -> u64 {
    match state
        .cache
        .distinct_count(&counter_key(kind, key, window))
        .await
    {
        Ok(size) => size.unwrap_or(0),
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter read failed: {}", e);
            0
        }
    }
}

/// Value of the counter `<kind>:<key>`; 0 when absent, unreachable or erroring (fail open).
async fn count(state: &AppState, kind: &str, key: &str, window: u64) -> u64 {
    match state.cache.get_count(&counter_key(kind, key, window)).await {
        Ok(value) => value.unwrap_or(0),
        Err(e) => {
            tracing::warn!(counter = kind, "Protection counter read failed: {}", e);
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(byte: u8) -> ProtectionKey {
        ProtectionKey::from_bytes(vec![byte; 32]).unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn keys_are_keyed_and_stable() {
        let k = key(1);
        let a = k.ip_key(ip("203.0.113.5"));
        // Stable: the same key and value give the same answer.
        assert_eq!(a, k.ip_key(ip("203.0.113.5")));
        assert_eq!(a.len(), 16);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        // Different values differ.
        assert_ne!(a, k.ip_key(ip("203.0.113.6")));
        // Not an unkeyed hash of the value: a second key disagrees (and so does the plain value).
        assert_ne!(a, key(2).ip_key(ip("203.0.113.5")));
        assert!(!a.contains("203"));
        // The same text in two roles is two unrelated keys.
        assert_ne!(
            k.device_key("203.0.113.5").unwrap(),
            k.ip_key(ip("203.0.113.5"))
        );
        assert_ne!(k.account_key("203.0.113.5"), k.ip_key(ip("203.0.113.5")));
    }

    #[test]
    fn key_change_changes_every_key() {
        let (a, b) = (key(1), key(2));
        assert_ne!(a.ip_key(ip("203.0.113.5")), b.ip_key(ip("203.0.113.5")));
        assert_ne!(a.ip_key(ip("2001:db8::1")), b.ip_key(ip("2001:db8::1")));
        assert_ne!(a.device_key("fp-1"), b.device_key("fp-1"));
        assert_ne!(
            a.account_key("someone@example.com"),
            b.account_key("someone@example.com")
        );
    }

    #[test]
    fn ipv6_groups_by_slash_64() {
        let k = key(1);
        // One subscriber's /64: any host part is the same client.
        assert_eq!(
            k.ip_key(ip("2001:db8:1:2::1")),
            k.ip_key(ip("2001:db8:1:2:ffff:ffff:ffff:ffff"))
        );
        // Another /64 is another client.
        assert_ne!(
            k.ip_key(ip("2001:db8:1:2::1")),
            k.ip_key(ip("2001:db8:1:3::1"))
        );
        // An IPv4-mapped IPv6 address is the IPv4 address.
        assert_eq!(
            k.ip_key(ip("::ffff:203.0.113.5")),
            k.ip_key(ip("203.0.113.5"))
        );
    }

    #[test]
    fn breach_memo_key_follows_the_account_and_the_stored_hash() {
        let k = key(1);
        let user = Uuid::new_v4();
        let memo = k.breach_memo_key(user, "$argon2id$hash-one");
        assert_eq!(memo, k.breach_memo_key(user, "$argon2id$hash-one"));
        assert!(memo.starts_with(&format!("breach_ok:{user}:")));
        let tag = memo.rsplit(':').next().unwrap();
        assert_eq!(tag.len(), 8);
        assert!(tag.chars().all(|c| c.is_ascii_hexdigit()));
        // A password change (a new stored hash), another account or another server key: new key.
        assert_ne!(memo, k.breach_memo_key(user, "$argon2id$hash-two"));
        assert_ne!(
            memo,
            k.breach_memo_key(Uuid::new_v4(), "$argon2id$hash-one")
        );
        assert_ne!(memo, key(2).breach_memo_key(user, "$argon2id$hash-one"));
        // The hash itself is not in the key.
        assert!(!memo.contains("argon2"));
    }

    #[test]
    fn a_device_key_needs_a_fingerprint() {
        let k = key(1);
        assert_eq!(k.device_key(""), None);
        assert_eq!(k.device_key("   "), None);
        assert_eq!(k.device_key(" fp-1 "), k.device_key("fp-1"));
        assert_ne!(k.device_key("fp-1"), k.device_key("fp-2"));
    }

    #[test]
    fn account_key_normalises_the_spelling() {
        let k = key(1);
        assert_eq!(
            k.account_key(" Someone@Example.COM "),
            k.account_key("someone@example.com")
        );
        assert_eq!(
            k.account_key("+91 98765-43210"),
            k.account_key("+919876543210")
        );
        assert_eq!(
            k.account_key("919876543210"),
            k.account_key("+919876543210")
        );
        assert_eq!(k.account_key("Dr.Rao"), k.account_key("dr.rao"));
        assert_ne!(
            k.account_key("a@example.com"),
            k.account_key("b@example.com")
        );
    }

    #[test]
    fn a_short_key_is_refused_and_never_printed() {
        let err = ProtectionKey::from_bytes(b"SHORTSECRETVALUE".to_vec()).unwrap_err();
        assert!(err.contains("too short"), "{err}");
        assert!(!err.contains("SHORTSECRETVALUE"), "{err}");
        let shown = format!("{:?}", key(7));
        assert!(
            !shown.contains('7') && shown.contains("redacted"),
            "{shown}"
        );
    }

    #[test]
    fn a_random_key_differs_per_process_call() {
        let (a, b) = (ProtectionKey::random(), ProtectionKey::random());
        assert_ne!(a.ip_key(ip("203.0.113.5")), b.ip_key(ip("203.0.113.5")));
    }
}
