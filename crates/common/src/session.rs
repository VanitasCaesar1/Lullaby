use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Session {
    pub id: Uuid,
    pub user_id: Uuid,
    pub refresh_token_hash: String,
    pub user_agent: Option<String>,
    pub ip_address: Option<String>,
    pub created_at: DateTime<Utc>,
    pub last_used: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    /// SHA-256 hash of device fingerprint for session binding
    #[serde(default)]
    pub device_fingerprint: Option<String>,
    /// Token family ID for refresh token rotation (replay detection)
    #[serde(default)]
    pub family_id: Option<Uuid>,
    /// When this session's refresh token was rotated (old token replaced)
    #[serde(default)]
    pub rotated_at: Option<DateTime<Utc>>,
    /// Whether this session was revoked (e.g. due to token replay)
    #[serde(default)]
    pub is_revoked: bool,
    /// Number of times this session's refresh token has been rotated.
    /// Not capped: a session ends by its idle and absolute lifetimes (`SessionLifetime`).
    #[serde(default)]
    pub rotation_count: u32,
    // ── Device metadata (parsed from User-Agent) ──
    /// Human-readable device name ("Chrome on macOS")
    #[serde(default)]
    pub device_name: Option<String>,
    /// Device category: "desktop", "mobile", "tablet", "bot", "unknown"
    #[serde(default)]
    pub device_type: Option<String>,
    /// Operating system ("macOS 14.1", "iOS 17.2")
    #[serde(default)]
    pub os: Option<String>,
    /// Browser name + version ("Chrome 121", "Safari 17")
    #[serde(default)]
    pub browser: Option<String>,
    // ── Geographic context (from IP) ──
    /// Country name ("India", "United States")
    #[serde(default)]
    pub country: Option<String>,
    /// ISO 3166-1 alpha-2 country code ("IN", "US")
    #[serde(default)]
    pub country_code: Option<String>,
    /// City name ("Mumbai", "San Francisco")
    #[serde(default)]
    pub city: Option<String>,
    // ── Organization context (for org-scoped token refresh) ──
    /// Organization ID for org-scoped sessions
    #[serde(default)]
    pub org_id: Option<Uuid>,
    /// Organization type: "clinic", "hospital", "advertiser_org"
    #[serde(default)]
    pub org_type: Option<String>,
    // ── App source tracking (Section 17: Session Management) ──
    /// The bucket this session counts against for the per-client session cap: the `app_source`
    /// the sign-in sent, else its client id (`max_sessions_per_user` of that client).
    #[serde(default)]
    pub app_source: Option<String>,
    /// OAuth client_id that created this session (nullable for direct logins)
    #[serde(default)]
    pub client_id: Option<String>,
    /// Latest moment this session may last until, set only on sessions that existed when
    /// migration 044 ran (their expiry then). `None`: sign-in time plus the client class's
    /// absolute lifetime, see [`Session::absolute_deadline`].
    #[serde(default)]
    pub absolute_expires_at: Option<DateTime<Utc>>,
    /// How this session was signed in (`sessions.auth_amr`, `auth_acr`, `auth_time`, migration
    /// 060): the one record every token minted from the session copies.
    #[serde(default)]
    pub assurance: SessionAssurance,
    /// The organization whose IdP signed this session in: an SSO-bound session acts only in it
    /// (enterprise SSO design §A.5). `None` for every other session.
    #[serde(default)]
    pub sso_org_id: Option<Uuid>,
    /// The factor that signed this session in (`sessions.auth_factor_ref`, migration 067), as
    /// [`crate::factor::FactorRef`] writes it: `passkey:<credential id hex>`, `totp` or
    /// `phone:<credential id>`. `None` for every other sign-in. A factor enrolled in this session
    /// is anchored only if this factor is (design §A.9 rule 4).
    #[serde(default)]
    pub auth_factor_ref: Option<String>,
    /// The latest moment the organization's session cap allows (`sessions.org_cap_at`, migration
    /// 064; enterprise SSO design B7). Stamped by the store from the organization the session
    /// acts in; `None` when it has no cap.
    #[serde(default)]
    pub org_cap_at: Option<DateTime<Utc>>,
    /// The organization's idle limit in seconds (`sessions.org_idle_secs`, B7); `None` for none.
    #[serde(default)]
    pub org_idle_secs: Option<i32>,
    /// Native-class session (`sessions.native`, migration 112): created for a client whose
    /// `native` setting was on, so it lasts as [`SessionLifetime::native`]; otherwise
    /// [`SessionLifetime::web`]. Set once, at creation.
    #[serde(default)]
    pub native: bool,
}

/// `acr` of a sign-in with two factor classes.
pub const ACR_MFA: &str = "urn:treato:mfa";
/// `acr` of Treato Health's strong sign-in.
pub const ACR_STRONG: &str = "urn:treato:strong";

/// How a session was signed in: the methods (`amr`), the class (`acr`) and when (`auth_time`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionAssurance {
    #[serde(default)]
    pub amr: Vec<String>,
    #[serde(default)]
    pub acr: Option<String>,
    #[serde(default)]
    pub auth_time: Option<DateTime<Utc>>,
}

impl SessionAssurance {
    /// The assurance of a sign-in whose ceremony verified `methods` at `at`, exactly as an
    /// access token records it: `mfa` and [`ACR_MFA`] only for two factor classes
    /// (`crate::amr`). No methods (a sign-in that proves none, such as a phone code today)
    /// records nothing.
    pub fn verified(methods: Option<&[String]>, at: DateTime<Utc>) -> Self {
        match methods {
            Some(methods) => {
                let amr = crate::amr::with_mfa_marker(methods);
                Self {
                    acr: crate::amr::is_multi_factor(&amr).then(|| ACR_MFA.to_string()),
                    amr,
                    auth_time: Some(at),
                }
            }
            None => Self::default(),
        }
    }

    /// `auth_time` as the Unix seconds a token carries.
    pub fn auth_time_secs(&self) -> Option<i64> {
        self.auth_time.map(|t| t.timestamp())
    }
}

/// How long a session lasts for its kind of client: `idle` after its last refresh and
/// `absolute` after sign-in, whichever ends first (plan decision D5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionLifetime {
    pub idle: Duration,
    pub absolute: Duration,
}

impl SessionLifetime {
    /// Browser sessions: every client not set as native, and sign-ins with no client.
    pub fn web() -> Self {
        Self {
            idle: Duration::hours(1),
            absolute: Duration::hours(24),
        }
    }

    /// Apps installed on a person's own phone, watch or computer (clients set as native).
    pub fn native() -> Self {
        Self {
            idle: Duration::days(30),
            absolute: Duration::days(90),
        }
    }

    /// The lifetime of a native-class (`true`) or browser-class (`false`) session.
    pub fn of(native: bool) -> Self {
        if native {
            Self::native()
        } else {
            Self::web()
        }
    }
}

/// Whether a session with this `client_id` was created by the hosted Treato ID sign-in, the only
/// sessions `POST /web/session` turns into a console cookie.
///
/// - `None`: the hosted sign-in pages (`/login`, `/login/mfa`, code, link, passkey and register
///   routes) called with no client, and the hosted SSO sign-in (`POST /sso/handoff`, design
///   §A.1). The page sends no `client_id` when no OAuth client is waiting, which is exactly the
///   sign-in to the account and console pages.
///
/// Every other client id is refused, including Treato's own apps (`treato-website`,
/// `treato-clinic`: their BFFs hold those tokens) and any registered third-party client (its
/// tokens are the client's, and the hosted page's OAuth sign-ins for it carry its id too).
/// Sessions of the old `treato-sso` client (the code exchange SSO used before the handoff) were
/// revoked by migration 066 and are refused here like any other client's.
pub fn is_hosted_sign_in_client(client_id: Option<&str>) -> bool {
    client_id.is_none()
}

impl Session {
    pub fn new(user_id: Uuid, refresh_token_hash: String, expires_at: DateTime<Utc>) -> Self {
        let now = Utc::now();
        Self {
            id: Uuid::new_v4(),
            user_id,
            refresh_token_hash,
            user_agent: None,
            ip_address: None,
            created_at: now,
            last_used: now,
            expires_at,
            device_fingerprint: None,
            family_id: None,
            rotated_at: None,
            is_revoked: false,
            rotation_count: 0,
            device_name: None,
            device_type: None,
            os: None,
            browser: None,
            country: None,
            country_code: None,
            city: None,
            org_id: None,
            org_type: None,
            app_source: None,
            client_id: None,
            absolute_expires_at: None,
            assurance: SessionAssurance::default(),
            sso_org_id: None,
            auth_factor_ref: None,
            org_cap_at: None,
            org_idle_secs: None,
            native: false,
        }
    }

    /// Record the session's class: native (`true`) or browser (`false`).
    pub fn with_native(mut self, native: bool) -> Self {
        self.native = native;
        self
    }

    /// The lifetime of this session's class ([`Self::native`]).
    pub fn lifetime(&self) -> SessionLifetime {
        SessionLifetime::of(self.native)
    }

    /// Record the factor that signed this session in.
    pub fn with_auth_factor_ref(mut self, factor: Option<crate::factor::FactorRef>) -> Self {
        self.auth_factor_ref = factor.map(|f| f.to_string());
        self
    }

    /// Record how this session was signed in.
    pub fn with_assurance(mut self, assurance: SessionAssurance) -> Self {
        self.assurance = assurance;
        self
    }

    /// Set the token family ID (for refresh token rotation tracking)
    pub fn with_family(mut self, family_id: Uuid) -> Self {
        self.family_id = Some(family_id);
        self
    }

    pub fn with_metadata(mut self, user_agent: Option<String>, ip_address: Option<String>) -> Self {
        self.user_agent = user_agent;
        self.ip_address = ip_address;
        self
    }

    /// Set the app source and client_id for per-app session tracking.
    pub fn with_app_source(
        mut self,
        app_source: Option<String>,
        client_id: Option<String>,
    ) -> Self {
        self.app_source = app_source;
        self.client_id = client_id;
        self
    }

    /// Set parsed device info on the session.
    pub fn with_device_info(
        mut self,
        device_name: String,
        device_type: String,
        os: String,
        browser: String,
    ) -> Self {
        self.device_name = Some(device_name);
        self.device_type = Some(device_type);
        self.os = Some(os);
        self.browser = Some(browser);
        self
    }

    /// Set geographic info on the session.
    pub fn with_geo_info(
        mut self,
        country: Option<String>,
        country_code: Option<String>,
        city: Option<String>,
    ) -> Self {
        self.country = country;
        self.country_code = country_code;
        self.city = city;
        self
    }

    pub fn is_expired(&self) -> bool {
        Utc::now() > self.expires_at
    }

    /// The latest moment this session may last until: its own absolute lifetime, or the
    /// organization's cap when that is sooner (B7).
    pub fn absolute_deadline(&self, lifetime: SessionLifetime) -> DateTime<Utc> {
        let own = self
            .absolute_expires_at
            .unwrap_or(self.created_at + lifetime.absolute);
        match self.org_cap_at {
            Some(cap) => own.min(cap),
            None => own,
        }
    }

    /// The idle lifetime: the client class's, or the organization's limit when shorter (B7).
    fn idle(&self, lifetime: SessionLifetime) -> chrono::Duration {
        match self.org_idle_secs.filter(|s| *s > 0) {
            Some(secs) => lifetime.idle.min(chrono::Duration::seconds(secs.into())),
            None => lifetime.idle,
        }
    }

    /// The new `expires_at` a refresh at `now` gives this session: `now` plus the idle
    /// lifetime, never past the absolute deadline. `None` when the session has already ended.
    /// A session from before migration 044 is not judged by the idle rule until this refresh
    /// has set its expiry.
    pub fn refreshed_expiry(
        &self,
        now: DateTime<Utc>,
        lifetime: SessionLifetime,
    ) -> Option<DateTime<Utc>> {
        let deadline = self.absolute_deadline(lifetime);
        if self.is_revoked || now > self.expires_at || now >= deadline {
            return None;
        }
        let idle = self.idle(lifetime);
        if self.absolute_expires_at.is_none() && now > self.last_used + idle {
            return None;
        }
        // The organization's idle limit holds for every session it stamped, old ones included.
        if self
            .org_idle_secs
            .is_some_and(|s| s > 0 && now > self.last_used + chrono::Duration::seconds(s.into()))
        {
            return None;
        }
        Some((now + idle).min(deadline))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_session_lasts_as_its_recorded_class() {
        let native = Session::new(Uuid::new_v4(), "hash".into(), Utc::now()).with_native(true);
        assert_eq!(native.lifetime(), SessionLifetime::native());
        assert_eq!(native.lifetime().idle, Duration::days(30));
        assert_eq!(native.lifetime().absolute, Duration::days(90));

        // The class is the row's, whatever client id it carries.
        let mut web = Session::new(Uuid::new_v4(), "hash".into(), Utc::now());
        assert!(!web.native);
        assert_eq!(web.lifetime(), SessionLifetime::web());
        web.client_id = Some("some-phone-app".into());
        assert_eq!(web.lifetime().idle, Duration::hours(1));
        assert_eq!(web.lifetime().absolute, Duration::hours(24));
        assert_eq!(SessionLifetime::of(true), SessionLifetime::native());
        assert_eq!(SessionLifetime::of(false), SessionLifetime::web());
    }

    #[test]
    fn the_organization_cap_and_idle_limit_only_shorten_a_session() {
        let now = Utc::now();
        let lifetime = SessionLifetime::native();
        let mut s = session("treato-mobile", now - Duration::hours(2), now);
        let free = s.refreshed_expiry(now, lifetime).unwrap();
        // A cap three hours after sign-in: the refresh ends there.
        s.org_cap_at = Some(s.created_at + Duration::hours(3));
        assert_eq!(
            s.absolute_deadline(lifetime),
            s.created_at + Duration::hours(3)
        );
        assert_eq!(
            s.refreshed_expiry(now, lifetime),
            Some(s.created_at + Duration::hours(3))
        );
        // Past the cap: no refresh.
        assert_eq!(
            s.refreshed_expiry(s.created_at + Duration::hours(3), lifetime),
            None
        );
        // A cap later than the client's own lifetime changes nothing.
        s.org_cap_at = Some(s.created_at + Duration::days(3650));
        assert_eq!(s.refreshed_expiry(now, lifetime), Some(free));
        // An idle limit of 30 minutes: a refresh 20 minutes after the last use gives 30 more; one
        // 40 minutes after is refused.
        s.org_cap_at = None;
        s.org_idle_secs = Some(1800);
        let later = now + Duration::minutes(20);
        assert_eq!(
            s.refreshed_expiry(later, lifetime),
            Some(later + Duration::minutes(30))
        );
        s.expires_at = now + Duration::days(1);
        assert_eq!(
            s.refreshed_expiry(now + Duration::minutes(40), lifetime),
            None
        );
    }

    #[test]
    fn only_the_hosted_sign_in_clients_convert() {
        assert!(is_hosted_sign_in_client(None));
        for other in [
            "treato-sso",
            "treato-website",
            "treato-clinic",
            "treato-mobile",
            "treato-health",
            "partner-app",
            "",
        ] {
            assert!(!is_hosted_sign_in_client(Some(other)), "{other}");
        }
    }

    fn session(client_id: &str, signed_in: DateTime<Utc>, last_used: DateTime<Utc>) -> Session {
        let mut s = Session::new(
            Uuid::new_v4(),
            "hash".into(),
            signed_in + Duration::days(90),
        );
        s.client_id = Some(client_id.into());
        s.created_at = signed_in;
        s.last_used = last_used;
        s
    }

    #[test]
    fn a_web_session_ends_after_an_idle_hour_or_a_day() {
        let now = Utc::now();
        let web = SessionLifetime::web();

        let active = session(
            "treato-website",
            now - Duration::hours(3),
            now - Duration::minutes(10),
        );
        assert_eq!(
            active.refreshed_expiry(now, web),
            Some(now + Duration::hours(1))
        );

        let idle = session(
            "treato-website",
            now - Duration::hours(3),
            now - Duration::minutes(61),
        );
        assert_eq!(idle.refreshed_expiry(now, web), None);

        let near_end = session(
            "treato-website",
            now - Duration::hours(23) - Duration::minutes(30),
            now,
        );
        assert_eq!(
            near_end.refreshed_expiry(now, web),
            Some(near_end.created_at + Duration::hours(24)),
            "never past the absolute deadline"
        );

        let old = session(
            "treato-website",
            now - Duration::hours(25),
            now - Duration::minutes(1),
        );
        assert_eq!(old.refreshed_expiry(now, web), None);
    }

    #[test]
    fn a_native_session_lasts_30_idle_days_and_90_in_all() {
        let now = Utc::now();
        let native = SessionLifetime::native();

        let used_last_month = session(
            "treato-mobile",
            now - Duration::days(60),
            now - Duration::days(29),
        );
        assert_eq!(
            used_last_month.refreshed_expiry(now, native),
            Some(now + Duration::days(30))
        );

        let idle = session(
            "treato-mobile",
            now - Duration::days(60),
            now - Duration::days(31),
        );
        assert_eq!(idle.refreshed_expiry(now, native), None);

        let old = session(
            "treato-mobile",
            now - Duration::days(91),
            now - Duration::days(1),
        );
        assert_eq!(old.refreshed_expiry(now, native), None);
    }

    #[test]
    fn a_session_from_before_the_change_keeps_its_expiry() {
        let now = Utc::now();
        // Signed in on the website a week ago and last refreshed three hours ago; its expiry
        // then was 90 days out. Neither the day cap nor the idle hour ends it.
        let mut s = session(
            "treato-website",
            now - Duration::days(7),
            now - Duration::hours(3),
        );
        s.absolute_expires_at = Some(s.expires_at);
        let web = SessionLifetime::web();
        assert_eq!(s.refreshed_expiry(now, web), Some(now + Duration::hours(1)));
        assert_eq!(s.absolute_deadline(web), s.expires_at);
    }

    #[test]
    fn a_revoked_or_expired_session_is_not_refreshed() {
        let now = Utc::now();
        let mut revoked = session("treato-mobile", now - Duration::days(1), now);
        revoked.is_revoked = true;
        assert_eq!(
            revoked.refreshed_expiry(now, SessionLifetime::native()),
            None
        );

        let mut expired = session("treato-mobile", now - Duration::days(1), now);
        expired.expires_at = now - Duration::seconds(1);
        assert_eq!(
            expired.refreshed_expiry(now, SessionLifetime::native()),
            None
        );
    }
}
