mod authz_sync;
mod client_ip;
mod cookies;
#[cfg(test)]
mod developer_tests;
#[cfg(test)]
mod docs_tests;
mod error;
mod handlers;
#[cfg(test)]
mod jwt_template_routes_tests;
#[cfg(test)]
mod key_lifecycle_tests;
#[cfg(test)]
mod key_ring_tests;
mod log_stream_worker;
#[cfg(test)]
mod log_stream_worker_tests;
#[cfg(test)]
mod log_streams_routes_tests;
mod middleware;
mod openapi;
mod openfga_roles;
#[cfg(test)]
mod openfga_test_server;
mod protection;
mod ratelimit;
mod route_policy;
mod routes;
#[cfg(test)]
mod routes_tests;
#[cfg(test)]
mod saml_keys_tests;
mod sanitize;
mod scim;
mod scim_worker;
#[cfg(test)]
mod security_flow_tests;
mod security_headers;
#[cfg(test)]
mod signing_keys_routes_tests;
#[cfg(test)]
mod signing_keys_tests;
mod sso_binding;
#[cfg(test)]
mod test_http;
#[cfg(test)]
mod test_support;
mod web_session;
#[cfg(test)]
mod web_session_tests;

use std::sync::Arc;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};
use treato_auth_core::{
    EmailOtpService, EmailService, JwtService, SmsService, WebAuthnService, WebhookService,
};
use treato_common::config::{WebauthnConfig, DEFAULT_WEBAUTHN_ORIGIN, DEFAULT_WEBAUTHN_RP_ID};
use treato_common::{ConditionalAccessPolicy, Config, PasswordPolicy};
use treato_storage::{CacheStore, GeoIpResolver, Storage};

#[derive(Clone)]
pub struct AppState {
    pub config: Arc<Config>,
    pub storage: Arc<Storage>,
    pub cache: Arc<CacheStore>,
    pub geoip: Arc<GeoIpResolver>,
    pub jwt_service: Arc<JwtService>,
    /// The signing keys: the active key signs ID tokens and access tokens, every published key
    /// verifies, and the JWKS served at `/.well-known/jwks.json` comes from it. Swapped as a whole
    /// when the `signing_keys` table changes (`treato_auth_core::key_ring`).
    pub key_ring: Arc<treato_auth_core::KeyRing>,
    /// Every organization's SAML service-provider key (phase C): opened keys cached per
    /// organization, emptied by a notification when `saml_sp_keys` changes.
    pub saml_keys: Arc<treato_auth_core::SamlKeys>,
    pub webauthn: Arc<WebAuthnService>,
    pub email_service: Arc<EmailService>,
    pub webhook_service: Arc<WebhookService>,
    pub sms_service: Arc<SmsService>,
    pub email_otp_service: Arc<EmailOtpService>,
    pub password_policy: Arc<PasswordPolicy>,
    pub breach_checker: Arc<treato_auth_core::BreachChecker>,
    /// Turnstile verifier; `None` when `TURNSTILE_SECRET` is unset (captcha then fails closed).
    pub captcha_verifier: Option<Arc<treato_auth_core::TurnstileVerifier>>,
    pub conditional_access: Arc<ConditionalAccessPolicy>,
    pub admin_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `POST /internal/api-keys/verify`: 600 a minute per address, counted apart from the strict
    /// 30 a minute the step-up and erasure routes share (`apikeys:<address>`, Wave 4 item 3).
    pub api_key_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `GET /internal/events`: 120 a minute per address (`events:<address>`, Wave 4 item 4),
    /// counted apart from the strict 30 a minute the step-up and erasure routes share.
    pub events_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `POST /internal/users`, `PUT /internal/users/:id/placeholder-phone` and
    /// `GET /internal/users/:id/profile`: 600 a minute per address (`identities:<address>`,
    /// placeholder identities), apart from the strict directory bucket: every desk registration
    /// and every first Treato Health request draws on them.
    pub identity_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// Items of the bulk directory routes: 5,000 a minute per machine client
    /// (`directory_items`, keyed by client id), on top of the one request each call costs in
    /// `admin_rate_limiter`'s `directory:<address>` bucket.
    pub directory_items_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `/developer/v1/*`, before authentication: 600 a minute per address (`developer:<address>`,
    /// Wave 4 item 3, `developer_middleware`).
    pub developer_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    /// `/developer/v1/*`, after authentication: 120 a minute per credential
    /// (`developer_cred:<kind>:<id>`).
    pub developer_credential_rate_limiter: Arc<ratelimit::AdminRateLimiter>,
    pub public_rate_limiter: Arc<ratelimit::PublicRateLimiter>,
    /// Sends batches of audit events to a log stream's receiver: the log-stream worker and the
    /// console's `test` route share it (a stub in tests).
    pub log_stream_sink: Arc<dyn treato_auth_core::log_stream::Sink>,
    /// OpenFGA-backed global-role resolver. `None` disables it (falls back to
    /// the legacy SQL `user_global_roles` path). See `openfga_roles`.
    pub openfga_roles: Option<Arc<openfga_roles::OpenFgaRoles>>,
    /// DNS and HTTP lookups for organization domain verification (a fake in tests).
    pub domain_probe: Arc<dyn treato_auth_core::DomainProbe>,
    /// Keys the HMAC of every address, device and identifier the protection counters hold
    /// (`PROTECTION_KEY`; random per process on a run without it).
    pub protection_key: Arc<protection::ProtectionKey>,
}

impl AppState {
    /// Verify a bearer access token on the request path. A token naming a `kid` the key ring does not
    /// hold may have been signed by a key another instance added a moment ago: the ring reloads
    /// (at most one reload every 5 seconds per instance, however many such tokens arrive) and the
    /// check is retried once. Every request-path caller uses this; `verify_access_token` stays the
    /// synchronous check over the current snapshot.
    pub async fn verify_bearer(
        &self,
        token: &str,
    ) -> treato_common::Result<treato_auth_core::Claims> {
        match self.jwt_service.verify_access_token(token) {
            Err(treato_common::Error::UnknownKid(_)) => {
                self.key_ring.reload_rate_limited().await;
                self.jwt_service.verify_access_token(token)
            }
            other => other,
        }
    }

    /// [`verify_bearer`](Self::verify_bearer) for an organization M2M token
    /// (`JwtService::verify_org_m2m_token`): the same one rate-limited ring reload and retry on an
    /// unknown `kid`.
    pub async fn verify_org_m2m_bearer(
        &self,
        token: &str,
    ) -> treato_common::Result<treato_auth_core::OrgM2mClaims> {
        match self.jwt_service.verify_org_m2m_token(token) {
            Err(treato_common::Error::UnknownKid(_)) => {
                self.key_ring.reload_rate_limited().await;
                self.jwt_service.verify_org_m2m_token(token)
            }
            other => other,
        }
    }
}

// Backwards compatibility alias
impl AppState {
    pub fn jwt(&self) -> &JwtService {
        &self.jwt_service
    }

    /// Resolve a user's effective global roles for the JWT `treato.global_roles`
    /// hint. Prefers OpenFGA (the single source of truth, fail-open to empty);
    /// falls back to the legacy SQL `user_global_roles` path when the OpenFGA
    /// resolver is not configured.
    ///
    /// NOTE: this is a coarse UI HINT, not an authorization gate. Do not use it
    /// for security decisions (see `impersonate.rs`, which reads the
    /// authoritative user record instead).
    pub async fn resolve_global_roles(&self, user_id: uuid::Uuid) -> Vec<String> {
        if let Some(fga) = &self.openfga_roles {
            return fga.effective_global_roles(user_id).await;
        }
        self.storage
            .rbac()
            .get_global_roles(user_id)
            .await
            .unwrap_or_default()
    }
}

/// `treato-api --healthcheck`: GET /health on loopback and exit 0 on 200, 1
/// otherwise. Used by the Docker HEALTHCHECK so the image needs no curl.
async fn healthcheck() -> i32 {
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(3005);
    let url = format!("http://127.0.0.1:{port}/health");
    let client = match reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(4))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            eprintln!("healthcheck: cannot build http client: {e}");
            return 1;
        }
    };
    match client.get(&url).send().await {
        Ok(res) if res.status() == reqwest::StatusCode::OK => 0,
        Ok(res) => {
            eprintln!("healthcheck: {url} returned {}", res.status());
            1
        }
        Err(e) => {
            eprintln!("healthcheck: {url} unreachable: {e}");
            1
        }
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    if std::env::args().nth(1).as_deref() == Some("--healthcheck") {
        std::process::exit(healthcheck().await);
    }

    // Uptime counts from here.
    let _ = handlers::admin_stats::started_at();

    // Load .env file (silently ignore if missing)
    let _ = dotenvy::dotenv();

    // Initialize logging: JSON when LOG_FORMAT=json (default in containers, i.e.
    // when PORT is set), pretty otherwise. RUST_LOG filters either way.
    let json_logs = match std::env::var("LOG_FORMAT") {
        Ok(f) => f.eq_ignore_ascii_case("json"),
        Err(_) => std::env::var_os("PORT").is_some(),
    };
    let env_filter = tracing_subscriber::EnvFilter::new(
        std::env::var("RUST_LOG").unwrap_or_else(|_| "info,treato_api=debug".into()),
    );
    if json_logs {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .flatten_event(true)
                    .with_current_span(true)
                    .with_span_list(false),
            )
            .init();
    } else {
        tracing_subscriber::registry()
            .with(env_filter)
            .with(tracing_subscriber::fmt::layer())
            .init();
    }

    // Load config
    let mut config = Config::load("config.toml")?;
    tracing::info!("Loaded configuration");

    // Override key paths from env (persistent volume: /treato/auth-data/keys/)
    if let Ok(keys_dir) = std::env::var("KEYS_PATH") {
        tracing::info!(path = %keys_dir, "Overriding key paths from KEYS_PATH env");
        config.keys.hs256_secret_path = format!("{}/hs256.key", keys_dir);
        config.keys.rsa_private_key_path = format!("{}/rsa_private.pem", keys_dir);
        config.keys.rsa_public_key_path = format!("{}/rsa_public.pem", keys_dir);
    }

    // Bind host: env vars override config (Railway sets PORT). Default to 0.0.0.0
    // in containers (Railway, Docker) so the proxy can reach us.
    let host = std::env::var("HOST").unwrap_or_else(|_| {
        if std::env::var("PORT").is_ok() {
            "0.0.0.0".to_string()
        } else {
            config.server.host.clone()
        }
    });

    // Fail closed: a service on a public interface must not boot with open CORS,
    // a missing cache or a localhost issuer. TREATO_ALLOW_INSECURE=1 downgrades
    // the error to warnings for local Docker runs.
    if Config::allow_insecure_from_env() {
        tracing::error!(
            "TREATO_ALLOW_INSECURE is set: production safety checks are downgraded to warnings. \
             Never set this in production."
        );
        for problem in config.production_problems(&host) {
            tracing::warn!(%problem, "insecure configuration allowed by TREATO_ALLOW_INSECURE");
        }
    }
    if let Err(msg) = config.validate_for_production(&host) {
        tracing::error!("{msg}");
        anyhow::bail!(msg);
    }
    tracing::info!(
        deployment = config.deployment.effective_name().as_str(),
        named = config.deployment.name.is_some(),
        "Deployment identity"
    );

    // Initialize PostgreSQL storage
    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| config.storage.database_url.clone());
    // The one place the master keys are read: SECRETS_MASTER_KEYS (first entry active). Unset
    // means values are stored as they are (production validation above already refused that
    // unless TREATO_ALLOW_INSECURE=1); a malformed list is always fatal, never a silent downgrade.
    let secret_box = treato_common::SecretBox::from_env()
        .map_err(|e| anyhow::anyhow!("SECRETS_MASTER_KEYS is invalid: {e}"))?;
    if secret_box.is_enabled() {
        tracing::info!(
            active_kid = secret_box.active_kid().unwrap_or_default(),
            kids = secret_box.kids().len(),
            "Secrets at rest: encryption enabled"
        );
    } else {
        tracing::warn!("SECRETS_MASTER_KEYS is not set: TOTP, backup-code, webhook and SSO secrets are stored as plaintext");
    }
    // PROTECTION_KEY keys the protection counters. Production validation above refused a missing
    // or short one on a public bind; a short key is fatal anywhere, as a malformed master key is.
    let protection_key =
        match treato_common::config::protection_key_from_env().map_err(|e| anyhow::anyhow!(e))? {
            Some(bytes) => {
                protection::ProtectionKey::from_bytes(bytes).map_err(|e| anyhow::anyhow!(e))?
            }
            None => {
                tracing::warn!(
                    "PROTECTION_KEY is not set: using a random key for this process, so the \
                 stuffing counters reset on every restart"
                );
                protection::ProtectionKey::random()
            }
        };
    let storage = Storage::connect(&database_url, &config.database)
        .await?
        .with_secret_box(Arc::new(secret_box));
    tracing::info!("Connected to PostgreSQL");

    // Initialize JWT service
    // Priority: JWT_SECRET env var (base64) > file path > in-memory (ephemeral)
    let mut jwt_service = if let Ok(secret_b64) = std::env::var("JWT_SECRET") {
        // Decode base64 secret from env var — survives container restarts
        use base64::Engine;
        let secret = base64::engine::general_purpose::STANDARD
            .decode(secret_b64.trim())
            .map_err(|e| anyhow::anyhow!("JWT_SECRET is not valid base64: {}", e))?;
        if secret.len() < 32 {
            anyhow::bail!("JWT_SECRET must decode to at least 32 bytes");
        }
        tracing::info!("Loaded HS256 secret from JWT_SECRET env var");
        JwtService::with_secret(
            secret,
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    } else if !config.keys.hs256_secret_path.is_empty() {
        let secret = JwtService::load_or_generate_secret(&config.keys.hs256_secret_path)?;
        JwtService::with_secret(
            secret,
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    } else {
        tracing::warn!("No HS256 secret configured — tokens will not survive restarts");
        JwtService::new(
            config.jwt.issuer.clone(),
            config.jwt.access_token_ttl_secs,
            config.jwt.refresh_token_ttl_secs,
            config.jwt.mobile_refresh_token_ttl_secs,
        )
    };

    // Initialize the signing key (Wave 4, K1). With SECRETS_MASTER_KEYS the signing_keys table is
    // the source of truth: an empty one imports today's key (RSA_PRIVATE_KEY, else the key file)
    // under its existing kid, and once it has rows an old env key is ignored. Without master keys
    // the process keeps the single key and stores nothing. See `treato_auth_core::keys`.
    let public_bind = matches!(host.trim(), "0.0.0.0" | "::" | "[::]");
    let boot_keys = treato_auth_core::keys::boot_signing_keys(
        &storage,
        &treato_auth_core::keys::BootParams {
            seed_env: std::env::var("RSA_PRIVATE_KEY").ok(),
            key_path: config.keys.rsa_private_key_path.clone(),
            public_key_path: config.keys.rsa_public_key_path.clone(),
            public_bind,
            production: config.deployment.is_production(),
        },
    )
    .await?;
    tracing::info!(
        kid = %boot_keys.signer.kid,
        source = ?boot_keys.source,
        published = boot_keys.jwks.keys.len(),
        "RSA key pair ready for OIDC"
    );
    // Table mode reloads from `signing_keys` (the refresh tasks are started below); single-key
    // mode (no master keys) holds one static key.
    let ring_storage = if boot_keys.source == treato_auth_core::keys::BootSource::SingleKey {
        None
    } else {
        Some(Arc::new(storage.clone()))
    };
    let key_ring = treato_auth_core::KeyRing::from_boot(ring_storage, &boot_keys);

    // Compute port early — needed for WebAuthn base_url and server bind
    let port = std::env::var("PORT")
        .ok()
        .and_then(|p| p.parse::<u16>().ok())
        .unwrap_or(config.server.port);

    // Initialize WebAuthn service
    // RP ID must be the root domain (treatoapp.com) so passkeys work across
    // all subdomains (auth.treatoapp.com, api.treatoapp.com), the web apps and the
    // native apps. Settings come from [webauthn] and WEBAUTHN_* env vars; the legacy
    // WEBAUTHN_RP_ORIGIN and BASE_URL names still work as fallbacks.
    let webauthn_config =
        resolve_webauthn_config(&config.webauthn, port, &|k| std::env::var(k).ok());
    let webauthn = WebAuthnService::from_config(&webauthn_config)?;
    tracing::info!(
        rp_id = %webauthn.rp_id(),
        origins = webauthn.origin_count(),
        android_origins = webauthn.android_origin_count(),
        "Initialized WebAuthn service"
    );

    // Initialize Email service (Resend)
    let email_service = Arc::new(EmailService::new(config.email.clone()));
    if email_service.is_enabled() {
        tracing::info!("Initialized email service (Resend)");
    } else {
        tracing::info!("Email service disabled (RESEND_API_KEY not set)");
    }

    // Initialize Webhook service — load persistent configs from DB
    let webhook_configs = storage
        .webhooks()
        .list()
        .await
        .map(|list| list.into_iter().map(|(_, c)| c).collect::<Vec<_>>())
        .unwrap_or_default();
    // A client that cannot be built (no readable DNS configuration) is a boot failure: the
    // address filter must never be silently dropped.
    let webhook_service = WebhookService::for_deployment(webhook_configs, &config.deployment)?;
    tracing::info!(
        "Initialized webhook service ({} configs loaded from DB)",
        storage
            .webhooks()
            .list()
            .await
            .map(|l| l.len())
            .unwrap_or(0)
    );

    // Initialize cache (Dragonfly/Redis) — needed by OTP services and rate limiter
    let cache = CacheStore::connect(&config.cache).await;
    let cache_arc = Arc::new(cache);
    tracing::info!(
        "Cache layer initialized (available: {})",
        cache_arc.is_available().await
    );

    // Initialize SMS service (Message Central) — OTP state stored in Redis
    let sms_service = SmsService::new(config.sms.clone()).with_cache(Arc::clone(&cache_arc));
    if sms_service.is_enabled() {
        sms_service.warmup().await;
        tracing::info!(
            "Initialized SMS service (Message Central, phone auth enabled, Redis-backed OTP)"
        );
    } else {
        tracing::info!("SMS service disabled (MESSAGE_CENTRAL credentials not set)");
    }

    // Initialize Rate limiter

    // Initialize Email OTP service (uses Resend for sending, Redis for pending OTPs)
    let email_otp_service = EmailOtpService::new(
        Arc::clone(&email_service),
        config.sms.otp_expiry_secs, // reuse same TTL as phone OTP (default 300s)
    )
    .with_cache(Arc::clone(&cache_arc));
    if email_otp_service.is_enabled() {
        tracing::info!("Initialized email OTP service (Resend, Redis-backed OTP)");
    } else {
        tracing::info!("Email OTP service disabled (Resend not configured)");
    }

    // Register default OAuth clients for Treato ecosystem. localhost and exp:// redirects only
    // for a local run or when REGISTER_DEV_REDIRECTS=true (set on dev).
    let keep_dev = !public_bind
        || std::env::var("REGISTER_DEV_REDIRECTS").is_ok_and(|v| matches!(v.trim(), "1" | "true"));
    register_default_clients(&storage, keep_dev, public_bind).await?;

    // JWT audience allowlist: the issuer, Treato Health, and every registered
    // client id. Tokens whose `aud` is not in this set fail verification.
    {
        let client_ids: Vec<String> = storage
            .clients()
            .list()
            .await
            .map(|clients| clients.into_iter().map(|c| c.id).collect())
            .unwrap_or_default();
        tracing::info!(count = client_ids.len(), "Registered JWT audiences");
        jwt_service.set_expected_audiences(client_ids);
    }

    // Initialize GeoIP resolver
    let geoip = GeoIpResolver::new("data/GeoLite2-City.mmdb");

    // Extract policy configs before moving config into Arc
    let password_policy = config.password_policy.clone();
    let conditional_access = config.conditional_access.clone();

    // Wire the key ring to JwtService for RS256 access token signing and kid-based verification.
    jwt_service.set_key_ring(Arc::clone(&key_ring));
    tracing::info!("JwtService configured for RS256 access token signing");

    // The web app's cookie session and its same-origin check depend on the issuer being the
    // origin the app is served from. Refuse to start on one that is not an origin, rather than
    // refuse every sign-in later.
    let cookie_origin =
        web_session::issuer_origin(&config.jwt.issuer).map_err(|e| anyhow::anyhow!(e))?;
    tracing::info!(origin = %cookie_origin, "Browser sessions accept requests from this origin only");

    // L5: Warn about insecure defaults in production
    if config.cors.is_insecure() {
        tracing::warn!(
            "CORS is configured to allow ALL origins. \
             Set cors.allowed_origins in config.toml for production."
        );
    }
    if config.security.password_min_length < 8 {
        tracing::warn!(
            "Password minimum length is {} (recommended: 8+). \
             Set security.password_min_length in config.toml.",
            config.security.password_min_length
        );
    }

    // The log-stream sink (Wave 4, E3c). A client that cannot be built (no readable DNS
    // configuration) is a boot failure: the address filter must never be silently dropped.
    let log_stream_sink = treato_auth_core::log_stream::HttpSink::production(
        config.deployment.effective_name().as_str(),
    )?;
    let storage = Arc::new(storage);
    let saml_keys = treato_auth_core::SamlKeys::new(Arc::clone(&storage));
    let state = AppState {
        config: Arc::new(config),
        storage,
        cache: cache_arc,
        geoip: Arc::new(geoip),
        jwt_service: Arc::new(jwt_service),
        key_ring,
        saml_keys,
        webauthn: Arc::new(webauthn),
        email_service,
        webhook_service: Arc::new(webhook_service),
        sms_service: Arc::new(sms_service),
        email_otp_service: Arc::new(email_otp_service),
        password_policy: Arc::new(password_policy),
        breach_checker: Arc::new(treato_auth_core::BreachChecker::from_env()),
        captcha_verifier: treato_common::config::turnstile_secret_from_env()
            .map(|secret| Arc::new(treato_auth_core::TurnstileVerifier::new(secret))),
        conditional_access: Arc::new(conditional_access),
        admin_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::new(30, 60)),
        api_key_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("apikeys", 600, 60)),
        events_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("events", 120, 60)),
        identity_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("identities", 600, 60)),
        directory_items_limiter: Arc::new(ratelimit::AdminRateLimiter::named(
            "directory_items",
            ratelimit::DIRECTORY_ITEMS_PER_MINUTE,
            60,
        )),
        developer_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named("developer", 600, 60)),
        developer_credential_rate_limiter: Arc::new(ratelimit::AdminRateLimiter::named(
            "developer_cred",
            120,
            60,
        )),
        public_rate_limiter: Arc::new(ratelimit::PublicRateLimiter::new()),
        log_stream_sink: Arc::new(log_stream_sink),
        openfga_roles: openfga_roles::OpenFgaRoles::from_env().map(Arc::new),
        domain_probe: Arc::new(treato_auth_core::HickoryProbe::from_system()),
        protection_key: Arc::new(protection_key),
    };
    ratelimit::spawn_fallback_cleanup(
        Arc::clone(&state.public_rate_limiter),
        Arc::clone(&state.admin_rate_limiter),
        Arc::clone(&state.api_key_rate_limiter),
        Arc::clone(&state.events_rate_limiter),
        Arc::clone(&state.identity_rate_limiter),
        Arc::clone(&state.developer_rate_limiter),
        Arc::clone(&state.developer_credential_rate_limiter),
    );
    // Seat writer (migration 047): off unless AUTHZ_WRITER_ENABLED=true; on and incomplete is a
    // boot refusal, so a deploy never runs with seats silently not reaching OpenFGA.
    if let Some(writer) = authz_sync::WriterConfig::from_env()? {
        tracing::info!(
            reconcile_apply = writer.apply_reconcile,
            "Seat writer enabled: organization seats and platform roles go to OpenFGA; the \
             reconcile {}",
            if writer.apply_reconcile {
                "queues and applies the drift it finds (AUTHZ_RECONCILE_APPLY=true)"
            } else {
                "only reports drift (AUTHZ_RECONCILE_APPLY is off)"
            }
        );
        authz_sync::spawn_worker(
            Arc::clone(&state.storage),
            authz_sync::FgaWriter::new(writer),
        );
    }

    // The directory recompute worker (phase E7b) runs whether or not the seat writer is on: seat
    // changes queue in `authz_outbox` either way. It does nothing while `SCIM_ENABLED` is off.
    scim_worker::spawn_worker(state.clone());

    // Recovery holds (migration 101): removes the second factors of an account recovered with a
    // phone and an email code once the 72-hour wait is over, unless it was cancelled.
    handlers::recovery_hold::spawn_worker(state.clone());

    // Every route behind `auth_middleware` must have a bound-session policy (design §A.5): a
    // route added without one stops the server from starting.
    routes::verify_protected_routes(&state).map_err(|e| anyhow::anyhow!(e))?;

    // Build router — API routes take priority, static files are the fallback
    let app = routes::build_app(state.clone(), std::path::Path::new("static")).await;

    // Start server on the host resolved (and validated) at boot
    // Spawn data retention worker. The schedule (days per data class) is read from the
    // `retention_policies` table on every run, with the `[retention]` config as the fallback;
    // the run also gives inactive accounts their 48-hour erasure notice and executes due
    // erasures (see handlers::retention_admin::run_retention_cycle).
    {
        let retention = state.config.retention.clone();
        let base_url = state.config.email.base_url.clone();
        let storage = Arc::clone(&state.storage);
        let email_service = Arc::clone(&state.email_service);
        tokio::spawn(async move {
            // One-off, behind a `maintenance_runs` marker: later boots return at once.
            match storage.audit().redact_legacy_audit_details().await {
                Ok(r) if r.already_done => {}
                Ok(r) => tracing::info!(
                    scanned = r.scanned,
                    redacted = r.redacted,
                    chained_skipped = r.chained_skipped,
                    "Retention: redacted legacy audit details"
                ),
                Err(e) => tracing::error!(error = %e, "Retention: legacy audit redaction failed"),
            }
            let interval_hours = retention.cleanup_interval_hours.max(1) as u64;
            let mut interval =
                tokio::time::interval(std::time::Duration::from_secs(interval_hours * 3600));
            // Skip the first immediate tick — let the server start first
            interval.tick().await;
            loop {
                interval.tick().await;
                tracing::info!("Running data retention cleanup");
                handlers::retention_admin::run_retention_cycle(
                    &storage,
                    &email_service,
                    &retention,
                    &base_url,
                )
                .await;
                handlers::retention_admin::run_contact_data_retention(&storage, &retention).await;
            }
        });
    }

    // Mail owners when their IdP's signing certificate is about to run out (enterprise SSO
    // design B8). Five minutes after boot, then once a day: a deploy more often than daily must
    // not starve it, and the claim rows keep a rerun from mailing twice.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let day = std::time::Duration::from_secs(24 * 3600);
            let first = tokio::time::Instant::now() + std::time::Duration::from_secs(300);
            let mut interval = tokio::time::interval_at(first, day);
            loop {
                interval.tick().await;
                // Retired SP keys past their week (phase C): its own step, so a failure of the
                // notices never keeps a key alive and the reverse.
                match handlers::sso_cert_notice::wipe_sp_keys(&state, chrono::Utc::now()).await {
                    Ok(wiped) => tracing::info!(wiped, "Retired SP keys wiped"),
                    Err(e) => {
                        tracing::error!(error = %e.message(), "Wiping retired SP keys failed")
                    }
                }
                match handlers::sso_cert_notice::run_once(&state, chrono::Utc::now()).await {
                    Ok(sent) => tracing::info!(sent, "Certificate expiry notices"),
                    Err(e) => {
                        tracing::error!(error = %e.message(), "Certificate expiry notices failed")
                    }
                }
            }
        });
    }

    // Revoke setup links that ran out (enterprise SSO phase D, D9): once a day, so the
    // one-active-link rule frees the organization and the portal sessions end. Every request
    // already reads `expires_at`, so the task is housekeeping and the audit story, not the gate.
    {
        let state = state.clone();
        tokio::spawn(async move {
            let day = std::time::Duration::from_secs(24 * 3600);
            let first = tokio::time::Instant::now() + std::time::Duration::from_secs(420);
            let mut interval = tokio::time::interval_at(first, day);
            loop {
                interval.tick().await;
                match handlers::setup_link::expire_due(&state).await {
                    Ok(expired) => tracing::info!(expired, "Setup links expired"),
                    Err(e) => tracing::error!(error = %e.message(), "Expiring setup links failed"),
                }
            }
        });
    }

    // Note: Email OTP and SMS OTP cleanup workers are no longer needed —
    // Redis TTL handles expiry automatically.

    // Webhook delivery worker (hooks v2): sends the deliveries the audit store queued, retries
    // with backoff, and stops when the shutdown signal below is sent.
    let (webhook_shutdown_tx, webhook_shutdown_rx) = tokio::sync::watch::channel(false);
    // An organization's webhook suspended for repeated failures: its owners are told.
    {
        let alert_state = state.clone();
        state.webhook_service.set_suspended_handler(Arc::new(
            move |organization_id, webhook_id| {
                let state = alert_state.clone();
                Box::pin(async move {
                    handlers::security_alert::raise_webhook_suspended(
                        &state,
                        organization_id,
                        webhook_id,
                    )
                    .await;
                })
            },
        ));
    }
    let webhook_worker = Arc::clone(&state.webhook_service)
        .spawn_worker(Arc::clone(&state.storage), webhook_shutdown_rx.clone());

    // Key ring refresh (Wave 4, K2): a LISTEN task and a 10-second epoch poll reload the signing
    // keys when `signing_keys` changes. Nothing starts in single-key mode. Stops with the webhook
    // worker's shutdown signal.
    let key_ring_tasks = state.key_ring.spawn_refresh(
        database_url.clone(),
        treato_auth_core::key_ring::RefreshConfig::default(),
        webhook_shutdown_rx.clone(),
    );
    // SAML SP keys (phase C, C2): the same pair of tasks empties the opened-key cache when
    // `saml_sp_keys` changes, so a revoke takes effect on every instance within a notification.
    let saml_key_tasks = state.saml_keys.spawn_refresh(
        database_url.clone(),
        treato_auth_core::key_ring::RefreshConfig::default(),
        webhook_shutdown_rx,
    );

    // Signing-key promotion (Wave 4, K3): every minute, activate a rotation whose 30-minute wait
    // is over, retire the old signer for the longest token life plus 15 minutes, and expire what
    // has run out. Nothing to do in single-key mode, where the table is not used.
    let key_promotion = if state.storage.secret_box().is_enabled() {
        Some(treato_auth_core::key_lifecycle::spawn(
            Arc::clone(&state.storage),
            Arc::clone(&state.key_ring),
            treato_auth_core::key_lifecycle::retire_window(
                state.config.jwt.access_token_ttl_secs,
                state.config.security.impersonation_ttl_secs,
            ),
            webhook_shutdown_tx.subscribe(),
        ))
    } else {
        None
    };

    // Log streams (Wave 4, E3a, E3c): every two seconds, send what is waiting to each due
    // stream. No stream exists until an owner creates one.
    let log_streams = log_stream_worker::spawn(
        Arc::clone(&state.storage),
        state.config.retention.clone(),
        Arc::clone(&state.log_stream_sink),
        webhook_shutdown_tx.subscribe(),
    );

    let addr = format!("{}:{}", host, port);
    let listener = tokio::net::TcpListener::bind(&addr).await?;
    tracing::info!("Treato ID server listening on {}", addr);

    // L6: Graceful shutdown — listen for SIGTERM/SIGINT and drain in-flight requests
    // The peer address feeds client_ip::client_ip_middleware.
    let served = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal())
    .await;

    // Let the webhook worker finish the pass in progress (at most one attempt timeout).
    let _ = webhook_shutdown_tx.send(true);
    if tokio::time::timeout(std::time::Duration::from_secs(15), webhook_worker)
        .await
        .is_err()
    {
        tracing::warn!("Webhook worker did not stop within 15s");
    }
    for task in key_ring_tasks
        .into_iter()
        .chain(saml_key_tasks)
        .chain(key_promotion)
        .chain(Some(log_streams))
    {
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
    }
    served?;

    tracing::info!("Server shut down gracefully");
    Ok(())
}

/// Graceful shutdown signal handler.
///
/// Waits for SIGINT (Ctrl+C) or SIGTERM (container orchestrator) and returns,
/// which triggers axum's graceful shutdown — in-flight requests are drained
/// before the server exits.
async fn shutdown_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c()
            .await
            .expect("failed to install Ctrl+C handler");
    };

    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("failed to install SIGTERM handler")
            .recv()
            .await;
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {
            tracing::info!("Received SIGINT (Ctrl+C), starting graceful shutdown...");
        }
        _ = terminate => {
            tracing::info!("Received SIGTERM, starting graceful shutdown...");
        }
    }
}

/// Register default OAuth clients for the Treato ecosystem.
///
/// BFF apps (website, clinic, ads, admin, watch) are confidential clients —
/// they exchange auth codes server-side and can safely store a secret.
/// Mobile is a public client (PKCE only, no secret).
///
/// Secrets are hashed with SHA-256 before storage. The plaintext secrets
/// live in each app's .env as AUTH_CLIENT_SECRET.
///
/// Existing rows are merged, not overwritten (`ClientStore::ensure_default`): dashboard edits
/// survive a restart, a set `OAUTH_SECRET_*` replaces the stored secret, an unset one never
/// removes it. `keep_dev` keeps localhost and `exp://` redirects; `public_bind` turns a BFF
/// client left without a secret into a warning (a boot refusal from the next release).
async fn register_default_clients(
    storage: &Storage,
    keep_dev: bool,
    public_bind: bool,
) -> anyhow::Result<()> {
    use treato_auth_core::JwtService;
    use treato_common::OAuthClient;

    // Helper: hash a client secret the same way token exchange validates it
    let hash = |secret: &str| -> String { JwtService::hash_refresh_token(secret) };

    // Client secrets are read from env vars so they can differ per environment
    // (dev vs production). Unset = a new row is public; an existing row keeps its secret.
    let website_secret = std::env::var("OAUTH_SECRET_WEBSITE").unwrap_or_default();
    let clinic_secret = std::env::var("OAUTH_SECRET_CLINIC").unwrap_or_default();
    let ads_secret = std::env::var("OAUTH_SECRET_ADS").unwrap_or_default();
    let admin_secret = std::env::var("OAUTH_SECRET_ADMIN").unwrap_or_default();
    let watch_secret = std::env::var("OAUTH_SECRET_WATCH").unwrap_or_default();
    // Unlike the clients below, the backend machine client is never registered without a
    // secret: with no `OAUTH_SECRET_BACKEND` there is no `treato-backend` client at all.
    let backend_secret = std::env::var("OAUTH_SECRET_BACKEND").unwrap_or_default();

    let mut default_clients = vec![
        // ── Confidential BFF clients ──────────────────────────────────
        {
            let mut c = OAuthClient::new(
                "treato-website".to_string(),
                "Treato Website".to_string(),
                vec![
                    "http://localhost:3100/api/auth/callback".to_string(),
                    "https://treatoapp.com/api/auth/callback".to_string(),
                ],
                vec![
                    "openid".to_string(),
                    "profile".to_string(),
                    "email".to_string(),
                    "offline_access".to_string(),
                ],
            )
            .as_first_party()
            .without_refresh_rotation()
            .with_max_sessions(5)
            .with_origins(vec![
                "https://treatoapp.com".to_string(),
                "http://localhost:3100".to_string(),
            ]);
            if !website_secret.is_empty() {
                c = c.with_secret(hash(&website_secret));
            }
            c
        },
        {
            let mut c = OAuthClient::new(
                "treato-ads".to_string(),
                "Treato Ads Dashboard".to_string(),
                vec![
                    "http://localhost:4322/api/auth/callback".to_string(),
                    "https://advertise.treatoapp.com/api/auth/callback".to_string(),
                ],
                vec![
                    "openid".to_string(),
                    "profile".to_string(),
                    "email".to_string(),
                    "offline_access".to_string(),
                ],
            )
            .as_first_party()
            .without_refresh_rotation()
            .with_max_sessions(3)
            .with_origins(vec![
                "https://advertise.treatoapp.com".to_string(),
                "http://localhost:4322".to_string(),
            ]);
            if !ads_secret.is_empty() {
                c = c.with_secret(hash(&ads_secret));
            }
            c
        },
        {
            let mut c = OAuthClient::new(
                "treato-admin".to_string(),
                "Treato Admin Dashboard".to_string(),
                vec![
                    "http://localhost:4321/api/auth/callback".to_string(),
                    "https://admin.treatoapp.com/api/auth/callback".to_string(),
                ],
                vec![
                    "openid".to_string(),
                    "profile".to_string(),
                    "email".to_string(),
                    "offline_access".to_string(),
                ],
            )
            .as_first_party()
            .without_refresh_rotation()
            .with_max_sessions(2)
            .with_origins(vec![
                "https://admin.treatoapp.com".to_string(),
                "http://localhost:4321".to_string(),
            ]);
            if !admin_secret.is_empty() {
                c = c.with_secret(hash(&admin_secret));
            }
            c
        },
        {
            let mut c = OAuthClient::new(
                "treato-clinic".to_string(),
                "Treato Clinic Dashboard".to_string(),
                vec![
                    "http://localhost:3000/api/auth/callback".to_string(),
                    "https://clinic.treatoapp.com/api/auth/callback".to_string(),
                ],
                vec![
                    "openid".to_string(),
                    "profile".to_string(),
                    "email".to_string(),
                    "offline_access".to_string(),
                ],
            )
            .as_first_party()
            .without_refresh_rotation()
            .with_max_sessions(3)
            .with_origins(vec![
                "https://clinic.treatoapp.com".to_string(),
                "http://localhost:3000".to_string(),
            ]);
            if !clinic_secret.is_empty() {
                c = c.with_secret(hash(&clinic_secret));
            }
            c
        },
        // ── Public clients (native apps, PKCE only) ─────────────────
        OAuthClient::new(
            "treato-mobile".to_string(),
            "Treato Mobile App".to_string(),
            vec![
                "treato://callback".to_string(),
                "exp://localhost:8081/callback".to_string(),
            ],
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
        )
        .as_first_party()
        .as_native()
        .without_refresh_rotation()
        .with_max_sessions(3),
        treato_health_client()?,
        OAuthClient::new(
            "treato-clinic-mobile".to_string(),
            "Treato Clinic Mobile App".to_string(),
            vec![
                "treato-clinic://callback".to_string(),
                "exp://localhost:8081/callback".to_string(),
            ],
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
        )
        .as_first_party()
        .as_native()
        .without_refresh_rotation()
        .with_max_sessions(2),
        OAuthClient::new(
            "treato-clinic-desktop".to_string(),
            "Treato Clinic Desktop".to_string(),
            vec!["treato-clinic://auth/callback".to_string()],
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
        )
        .as_first_party()
        .without_refresh_rotation()
        .with_max_sessions(3),
        OAuthClient::new(
            "treato-admin-mobile".to_string(),
            "Treato Admin Mobile App".to_string(),
            vec![
                "treato-admin://callback".to_string(),
                "exp://localhost:8081/callback".to_string(),
            ],
            vec![
                "openid".to_string(),
                "profile".to_string(),
                "email".to_string(),
                "offline_access".to_string(),
            ],
        )
        .as_first_party()
        .as_native()
        .without_refresh_rotation()
        .with_max_sessions(2),
        {
            let mut c = OAuthClient::new(
                "treato-watch".to_string(),
                "Treato Watch".to_string(),
                vec![
                    "http://localhost:3200/api/auth/callback".to_string(),
                    "https://watch.treatoapp.com/api/auth/callback".to_string(),
                ],
                vec![
                    "openid".to_string(),
                    "profile".to_string(),
                    "email".to_string(),
                    "offline_access".to_string(),
                ],
            )
            .as_first_party()
            .as_native()
            .without_refresh_rotation()
            .with_max_sessions(5)
            .with_origins(vec![
                "https://watch.treatoapp.com".to_string(),
                "http://localhost:3200".to_string(),
            ]);
            if !watch_secret.is_empty() {
                c = c.with_secret(hash(&watch_secret));
            }
            c
        },
    ];
    if !backend_secret.is_empty() {
        default_clients.push(backend_client(hash(&backend_secret)));
    }
    default_clients.push(liken_client());
    default_clients.extend(clinic_desktop_dev_client(
        std::env::var("OAUTH_ENABLE_DEV_DESKTOP_CLIENT").as_deref() == Ok("1"),
    ));

    for client in &default_clients {
        let (outcome, stored) = storage.clients().ensure_default(client, keep_dev).await?;
        tracing::debug!(
            client_id = %client.id,
            ?outcome,
            confidential = stored.secret_hash.is_some(),
            "Ensured default OAuth client"
        );
        if public_bind
            && BFF_CLIENT_IDS.contains(&client.id.as_str())
            && stored.secret_hash.is_none()
        {
            tracing::warn!(
                client_id = %client.id,
                "BFF client has no secret and acts as a public client: set its OAUTH_SECRET_* \
                 (this becomes a boot refusal in the next release)"
            );
        }
    }

    Ok(())
}

/// Browser apps with a server side (BFF): they must hold a client secret in production.
const BFF_CLIENT_IDS: [&str; 5] = [
    "treato-website",
    "treato-clinic",
    "treato-ads",
    "treato-admin",
    "treato-watch",
];

/// The backend (backendgo) as a machine client: confidential, first-party, no redirect URI, so
/// nobody can sign in through it. It may ask for `internal:erase`, `internal:read`,
/// `internal:step_up`, `directory:write`, `platform_roles:doctor_creator`, `platform_roles:admin`, `api_keys:verify`, `events:read` and `sign_in_links:send` with the
/// client-credentials grant (docs/INTERNAL_ERASURE.md, plan §7.3). `secret_hash` is the hashed
/// secret.
pub(crate) fn backend_client(secret_hash: String) -> treato_common::OAuthClient {
    treato_common::OAuthClient::new(
        middleware::BACKEND_CLIENT_ID.to_string(),
        "Treato Backend".to_string(),
        Vec::new(),
        vec![
            middleware::SCOPE_INTERNAL_ERASE.to_string(),
            middleware::SCOPE_INTERNAL_READ.to_string(),
            middleware::SCOPE_INTERNAL_STEP_UP.to_string(),
            middleware::SCOPE_DIRECTORY_WRITE.to_string(),
            middleware::SCOPE_PLATFORM_ROLES_DOCTOR_CREATOR.to_string(),
            middleware::SCOPE_PLATFORM_ROLES_ADMIN.to_string(),
            middleware::SCOPE_API_KEYS_VERIFY.to_string(),
            middleware::SCOPE_EVENTS_READ.to_string(),
            middleware::SCOPE_SIGN_IN_LINKS_SEND.to_string(),
        ],
    )
    .as_first_party()
    .with_secret(secret_hash)
}

/// The clinic desktop app's dev build (`npm run tauri:dev`) signs in through a loopback redirect, because a dev
/// binary on macOS cannot receive a custom-scheme link. Registered only where `OAUTH_ENABLE_DEV_DESKTOP_CLIENT=1`
/// (the DEV auth server), never in production. Public, PKCE required, one exact redirect.
fn clinic_desktop_dev_client(enabled: bool) -> Option<treato_common::OAuthClient> {
    if !enabled {
        return None;
    }
    let mut client = treato_common::OAuthClient::new(
        "treato-clinic-desktop-dev".to_string(),
        "Treato Clinic Desktop (dev)".to_string(),
        vec!["http://127.0.0.1:47321/auth/callback".to_string()],
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "email".to_string(),
            "offline_access".to_string(),
        ],
    )
    .as_first_party();
    client.require_pkce = true;
    Some(client)
}

fn treato_health_client() -> anyhow::Result<treato_common::OAuthClient> {
    let mut redirects = vec![
        "com.treatoapp.health://oauth2redirect".to_string(),
        "com.treatoapp.health.dev://oauth2redirect".to_string(),
    ];
    if let Ok(uri) = std::env::var("HEALTH_PRODUCTION_REDIRECT_URI") {
        let parsed: http::Uri = uri.parse().map_err(|_| {
            anyhow::anyhow!("HEALTH_PRODUCTION_REDIRECT_URI must be a valid absolute HTTPS URI")
        })?;
        if parsed.scheme_str() != Some("https")
            || parsed.authority().is_none()
            || parsed.path() != "/mobile/health/oauth2redirect"
            || parsed.query().is_some()
        {
            anyhow::bail!(
                "HEALTH_PRODUCTION_REDIRECT_URI must be HTTPS with path /mobile/health/oauth2redirect and no query"
            );
        }
        redirects.push(uri);
    }

    Ok(treato_common::OAuthClient::new(
        "treato-health".to_string(),
        "Treato Health".to_string(),
        redirects,
        vec!["health.session".to_string(), "offline_access".to_string()],
    )
    .as_first_party()
    .with_max_sessions(3)
    .with_token_policy(900, 604800, 2592000))
}

/// Liken (TRE-163), the consumer app: public, first-party, native redirects only, PKCE required.
/// Sign-in itself goes through `/otp/verify` with `client_id=liken`; registering the client puts
/// `liken` in the JWT audience allow-list that boot builds from the stored clients. No branding
/// URLs, as for Treato Health.
fn liken_client() -> treato_common::OAuthClient {
    let mut client = treato_common::OAuthClient::new(
        "liken".to_string(),
        "Liken".to_string(),
        vec![
            "com.treatoapp.liken://oauth2redirect".to_string(),
            "com.treatoapp.liken.dev://oauth2redirect".to_string(),
        ],
        vec![
            "openid".to_string(),
            "profile".to_string(),
            "offline_access".to_string(),
        ],
    )
    .as_first_party()
    .as_native()
    .with_max_sessions(3);
    client.require_pkce = true;
    client
}

/// Apply the legacy `WEBAUTHN_RP_ORIGIN` / `BASE_URL` env names on top of `[webauthn]`.
///
/// - `rp_id`: if `WEBAUTHN_RP_ID` is unset and the config still has the default, derive it from
///   the host of `BASE_URL` (the pre-config behaviour).
/// - `origins`: if `WEBAUTHN_RP_ORIGINS` is unset, `WEBAUTHN_RP_ORIGIN` or `BASE_URL` becomes the
///   first origin, followed by any configured origins other than the built-in localhost default.
///   With neither set and the default localhost RP, `http://localhost:{port}` is added so a
///   non-default local `PORT` keeps working.
fn resolve_webauthn_config(
    base: &WebauthnConfig,
    port: u16,
    env: &dyn Fn(&str) -> Option<String>,
) -> WebauthnConfig {
    let get = |k: &str| {
        env(k)
            .map(|v| v.trim().to_string())
            .filter(|v| !v.is_empty())
    };
    let mut cfg = base.clone();
    let base_url = get("BASE_URL").map(|v| v.trim_end_matches('/').to_string());

    if get("WEBAUTHN_RP_ID").is_none() && cfg.rp_id == DEFAULT_WEBAUTHN_RP_ID {
        if let Some(host) = base_url.as_deref().and_then(url_host) {
            cfg.rp_id = host;
        }
    }

    if get("WEBAUTHN_RP_ORIGINS").is_none() {
        let legacy = get("WEBAUTHN_RP_ORIGIN").or(base_url);
        match legacy {
            Some(first) => {
                let mut origins = vec![first];
                for o in &base.origins {
                    if o != DEFAULT_WEBAUTHN_ORIGIN && !origins.contains(o) {
                        origins.push(o.clone());
                    }
                }
                cfg.origins = origins;
            }
            None if cfg.rp_id == DEFAULT_WEBAUTHN_RP_ID => {
                let local = format!("http://localhost:{port}");
                if !cfg.origins.contains(&local) {
                    cfg.origins.push(local);
                }
            }
            None => {}
        }
    }
    cfg
}

/// Host part of an `http(s)://host[:port][/path]` URL (no port, no userinfo).
fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit('@').next()?.split(':').next()?;
    (!host.is_empty()).then(|| host.to_string())
}

#[cfg(test)]
mod tests {
    fn env_of<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.to_string())
        }
    }

    #[test]
    fn webauthn_legacy_base_url_is_first_origin_and_rp_id_source() {
        let base = WebauthnConfig::default();
        let env = env_of(&[("BASE_URL", "https://auth.treatoapp.com/")]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "auth.treatoapp.com");
        assert_eq!(cfg.origins, vec!["https://auth.treatoapp.com".to_string()]);
    }

    #[test]
    fn webauthn_explicit_rp_id_and_origins_win_over_legacy() {
        let base = WebauthnConfig {
            rp_id: "treatoapp.com".into(),
            origins: vec![
                "https://treatoapp.com".into(),
                "https://auth.treatoapp.com".into(),
            ],
            ..Default::default()
        };
        // WEBAUTHN_RP_ORIGINS is applied to `base` by Config::load, so its presence here
        // only has to stop the legacy fallback.
        let env = env_of(&[
            ("BASE_URL", "https://other.example"),
            ("WEBAUTHN_RP_ORIGINS", "x"),
            ("WEBAUTHN_RP_ID", "treatoapp.com"),
        ]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "treatoapp.com");
        assert_eq!(cfg.origins, base.origins);
    }

    #[test]
    fn webauthn_legacy_origin_keeps_configured_extras() {
        let base = WebauthnConfig {
            rp_id: "treatoapp.com".into(),
            origins: vec!["https://treatoapp.com".into()],
            ..Default::default()
        };
        let env = env_of(&[("BASE_URL", "https://auth.treatoapp.com")]);
        let cfg = resolve_webauthn_config(&base, 3005, &env);
        assert_eq!(cfg.rp_id, "treatoapp.com");
        assert_eq!(
            cfg.origins,
            vec![
                "https://auth.treatoapp.com".to_string(),
                "https://treatoapp.com".to_string()
            ]
        );
    }

    #[test]
    fn webauthn_local_default_follows_port() {
        let cfg = resolve_webauthn_config(&WebauthnConfig::default(), 8080, &|_| None);
        assert_eq!(cfg.rp_id, "localhost");
        assert!(cfg.origins.contains(&"http://localhost:8080".to_string()));
    }

    #[test]
    fn url_host_strips_scheme_port_path() {
        assert_eq!(
            url_host("https://a.b.com:8443/x").as_deref(),
            Some("a.b.com")
        );
        assert_eq!(
            url_host("http://localhost:3005").as_deref(),
            Some("localhost")
        );
        assert_eq!(url_host(""), None);
    }

    use super::{
        clinic_desktop_dev_client, liken_client, resolve_webauthn_config, treato_health_client,
        url_host,
    };
    use treato_common::config::WebauthnConfig;
    use treato_common::ClientType;

    #[test]
    fn clinic_desktop_dev_client_exists_only_when_enabled() {
        assert!(clinic_desktop_dev_client(false).is_none());

        let client = clinic_desktop_dev_client(true).unwrap();
        assert_eq!(client.id, "treato-clinic-desktop-dev");
        assert_eq!(client.client_type, ClientType::Public);
        assert!(client.secret_hash.is_none());
        assert!(client.first_party);
        assert!(client.require_pkce);
        assert_eq!(
            client.redirect_uris,
            vec!["http://127.0.0.1:47321/auth/callback"]
        );
        assert!(client.is_redirect_uri_valid("http://127.0.0.1:47321/auth/callback"));
        assert!(!client.is_redirect_uri_valid("http://127.0.0.1:47322/auth/callback"));
        assert!(!client.is_redirect_uri_valid("treato-clinic://auth/callback"));
    }

    #[test]
    fn treato_health_is_a_first_party_public_native_client() {
        let client = treato_health_client().unwrap();

        assert_eq!(client.id, "treato-health");
        assert_eq!(client.client_type, ClientType::Public);
        assert!(client.secret_hash.is_none());
        assert!(client.first_party);
        assert_eq!(
            client.redirect_uris,
            vec![
                "com.treatoapp.health://oauth2redirect",
                "com.treatoapp.health.dev://oauth2redirect"
            ]
        );
        assert_eq!(client.scopes, vec!["health.session", "offline_access"]);
        assert!(client.require_pkce);
        assert!(client.rotate_refresh_tokens);
        assert_eq!(client.access_token_ttl_secs, Some(900));
        assert_eq!(client.refresh_inactivity_ttl_secs, Some(604800));
        assert_eq!(client.refresh_absolute_ttl_secs, Some(2592000));
    }

    #[test]
    fn liken_is_a_first_party_public_native_client() {
        let client = liken_client();

        assert_eq!(client.id, "liken");
        assert_eq!(client.client_type, ClientType::Public);
        assert!(client.secret_hash.is_none());
        assert!(client.first_party);
        assert!(client.require_pkce);
        // Its sessions last as an installed app's, rotate on refresh and cap at three.
        assert!(client.native);
        assert!(client.rotate_refresh_tokens);
        assert_eq!(client.max_sessions_per_user, 3);
        assert_eq!(
            client.redirect_uris,
            vec![
                "com.treatoapp.liken://oauth2redirect",
                "com.treatoapp.liken.dev://oauth2redirect"
            ]
        );
        assert_eq!(client.scopes, vec!["openid", "profile", "offline_access"]);
        assert!(client.is_redirect_uri_valid("com.treatoapp.liken://oauth2redirect"));
        assert!(!client.is_redirect_uri_valid("com.treatoapp.health://oauth2redirect"));
        assert!(client.logo_url.is_none());
        assert!(client.privacy_policy_url.is_none());
        assert!(client.terms_url.is_none());
    }
}
