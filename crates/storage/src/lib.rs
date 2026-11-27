pub mod access_catalog;
pub mod account_deletion;
pub mod analytics;
pub mod audit;
pub mod authz_outbox;
pub mod branding;
pub mod cache;
pub mod clients;
pub mod codes;
pub mod consent;
pub mod consents;
pub mod credentials;
pub mod developer_scopes;
pub mod device_codes;
pub mod device_info;
pub mod directory;
pub mod erasure;
pub mod geoip;
pub mod groups;
pub mod incidents;
pub mod jwt_templates;
pub mod lockout;
pub mod log_streams;
pub mod machine_apps;
pub mod management_keys;
pub mod merges;
pub mod messaging;
pub mod one_time_tokens;
pub mod org_api_keys;
pub mod org_custom_roles;
pub mod organizations;
pub mod passkeys;
pub mod ratelimit;
pub mod rbac;
pub mod recovery;
pub mod retention;
pub mod rights_requests;
pub mod saml_sp_keys;
pub mod scim;
pub mod secrets;
pub mod sessions;
pub mod setup_links;
pub mod sign_in_experience;
pub mod signing_keys;
pub mod social;
pub mod sso_cert_notices;
pub mod sso_drafts;
pub mod sso_handoffs;
pub mod sso_idp_sessions;
pub mod sso_key_changes;
pub mod sso_link_pending;
pub mod sso_links;
pub mod sso_tests;
pub mod step_up_proofs;
pub mod test_db;
pub mod tokens;
pub mod upstream_providers;
pub mod user_admin;
pub mod users;
pub mod verification;
pub mod webhooks;

pub use account_deletion::{
    AccountDeletionStore, DeletionOtpChallenge, DeletionOtpDestination, OtpReservation,
};
pub use analytics::AnalyticsStore;
pub use audit::AuditStore;
pub use audit::LastSuccessfulLogin;
pub use audit::LegacyRedaction;
pub use audit::LoginStats24h;
pub use audit::PendingHook;
pub use audit::SecurityEventRow;
pub use cache::CacheStore;
pub use clients::{ClientStore, DeclaredOutcome};
pub use codes::CodeStore;
pub use consent::ConsentStore;
pub use consents::{ConsentStore as PrivacyConsentStore, GrantOutcome, NewConsent, NewNotice};
pub use credentials::{AccountMatch, CredentialStore, MovedCredentials};
pub use device_codes::DeviceCodeStore;
pub use device_info::{device_info_from_headers, parse_user_agent, DeviceInfo};
pub use directory::{DirectoryStore, GlobalRolesChange, Membership, SeatPut};
pub use erasure::{ErasureJob, ErasureStore, ExecuteOutcome, JobStatus};
pub use geoip::{GeoInfo, GeoIpResolver};
pub use groups::GroupStore;
pub use incidents::{Incident, IncidentStore, IncidentUpdate, NewIncident};
pub use lockout::{ImpersonationLogWithEmails, LockoutStore, RecordedFailure};
pub use merges::MergeStore;
pub use one_time_tokens::{NewOneTimeToken, OneTimeToken, OneTimeTokenPurpose, OneTimeTokenStore};
pub use organizations::OrganizationStore;
pub use passkeys::{NewPasskey, PasskeyInsert, PasskeyStore, StoredPasskeyRow};
pub use ratelimit::{CompositeRateLimiter, RateLimiter};
pub use rbac::{OrgMembership, RbacStore};
pub use recovery::{FactorHold, LadderAttempt, RecoveryCancelled, RecoveryStore};
pub use retention::{RetentionPolicy, RetentionSchedule, RetentionStore};
pub use rights_requests::{NewRightsRequest, RightsRequestStore, TransitionOutcome};
pub use scim::ScimStore;
pub use secrets::{SecretsStatus, SecretsStore};
pub use sessions::{
    BrowserExchange, BrowserSession, RefreshRotation, RefreshRotationOutcome, SessionStore,
};
pub use sign_in_experience::SignInExperienceStore;
pub use social::{CreateLink, SocialStore};
pub use sso_cert_notices::SsoCertNoticeStore;
pub use sso_drafts::{
    DiscardOutcome, DraftStatus, SaveOutcome, SsoDraft, SsoDraftStore, SubmitOutcome,
};
pub use sso_handoffs::{Initiated, SsoHandoff, SsoHandoffStore};
pub use sso_key_changes::{SsoKeyChange, SsoKeyChangeStore};
pub use sso_link_pending::{
    SsoLinkPending, SsoLinkPendingStore, MAX_PENDING_ATTEMPTS, PENDING_TTL_SECS,
};
pub use sso_links::{LinkClass, LinkClassCounts, LinkedVia, SsoLink, SsoLinkListing, SsoLinkStore};
pub use sso_tests::{NewSsoTestResult, SsoTestResult, SsoTestStore};
pub use step_up_proofs::{NewStepUpProof, SpentStepUpProof, StepUpProofStore};
pub use tokens::TokenStore;
pub use upstream_providers::{
    is_valid_provider_id, is_valid_secret_ref, LinkProfile, UpstreamLink, UpstreamProvider,
    UpstreamProviderStore,
};
pub use user_admin::{
    Contact, ExportCursor, ExportRow, Invitation, LinkedIdentity, Suspension, UserAdminStore,
    UserMembership, UserMetadata,
};
pub use users::{
    console_role_ineligibility, FactorsRemoved, GuardedWrite, RoleChange, TotpEnable, UserFilter,
    UserSort, UserStats, UserStore, PENDING_TOTP_TTL_SECS,
};
pub use verification::VerificationStore;
pub use webhooks::{DbHookDispatcher, HookDispatcher, NoopHookDispatcher, WebhookStore};

use sqlx::postgres::{PgPool, PgPoolOptions};

/// The connection a transaction derefs to: the type of the `conn` argument of the `_in` store
/// methods, for api code that writes several rows in one transaction.
pub use sqlx::PgConnection;
/// The transaction [`Storage::begin`] returns, for a function that hands one back.
pub type Tx = sqlx::Transaction<'static, sqlx::Postgres>;
use lullaby_common::config::DatabaseConfig;
use lullaby_common::SecretBox;
use lullaby_common::{Error, Result};
use std::sync::Arc;
use std::time::Duration;

/// Translate pool settings into sqlx options. A zero idle or lifetime timeout
/// means no limit.
fn pool_options(c: &DatabaseConfig) -> PgPoolOptions {
    let secs = |s: u64| (s > 0).then(|| Duration::from_secs(s));
    PgPoolOptions::new()
        .max_connections(c.max_connections)
        .min_connections(c.min_connections)
        .acquire_timeout(Duration::from_secs(c.acquire_timeout_secs))
        .idle_timeout(secs(c.idle_timeout_secs))
        .max_lifetime(secs(c.max_lifetime_secs))
}

/// Main storage handle wrapping PostgreSQL via sqlx.
/// Store methods are async and await sqlx directly.
#[derive(Clone)]
pub struct Storage {
    pool: PgPool,
    /// Shared by every `SignInExperienceStore` this handle creates (see that module).
    sign_in_experience_cache: sign_in_experience::SignInExperienceCache,
    /// Told about every audit row whose key fires a hook event (see `webhooks::HookDispatcher`).
    /// Held here, not in `AuditStore`, because stores are built per call from the pool.
    /// Default: `DbHookDispatcher`, which queues deliveries in `webhook_deliveries`.
    hooks: Arc<dyn HookDispatcher>,
    /// Master keys for secrets at rest. Stores wrap on write and unwrap on read with it, so
    /// nothing above the store boundary sees ciphertext. Default: disabled (values pass
    /// through); `main` and the test harness install the real one with
    /// [`Storage::with_secret_box`].
    secrets: Arc<SecretBox>,
    /// Seconds an audit write waits for the chain head (default
    /// [`audit::DEFAULT_CHAIN_LOCK_TIMEOUT_SECS`]); see [`Storage::with_audit_chain_lock_timeout_secs`].
    audit_chain_lock_timeout_secs: u64,
}

impl Storage {
    /// Connect to PostgreSQL with the given pool settings and run embedded migrations.
    pub async fn connect(database_url: &str, pool_config: &DatabaseConfig) -> Result<Self> {
        tracing::info!(
            max_connections = pool_config.max_connections,
            min_connections = pool_config.min_connections,
            acquire_timeout_secs = pool_config.acquire_timeout_secs,
            idle_timeout_secs = pool_config.idle_timeout_secs,
            max_lifetime_secs = pool_config.max_lifetime_secs,
            "Database pool settings"
        );
        let pool = pool_options(pool_config)
            .connect(database_url)
            .await
            .map_err(|e| Error::Storage(format!("Failed to connect to database: {}", e)))?;

        sqlx::migrate!("../../migrations")
            .run(&pool)
            .await
            .map_err(|e| Error::Storage(format!("Failed to run migrations: {}", e)))?;

        tracing::info!("Database migrations applied successfully");
        Ok(Self {
            hooks: DbHookDispatcher::shared(pool.clone()),
            pool,
            sign_in_experience_cache: Default::default(),
            secrets: Arc::new(SecretBox::disabled()),
            audit_chain_lock_timeout_secs: audit::DEFAULT_CHAIN_LOCK_TIMEOUT_SECS,
        })
    }

    /// Build a `Storage` whose pool connects lazily (on first query) and does
    /// not run migrations. Intended for tests that need an `AppState` without
    /// a live database; queries fail after `acquire_timeout_secs` if none exists.
    pub fn connect_lazy(database_url: &str, pool_config: &DatabaseConfig) -> Result<Self> {
        let pool = pool_options(pool_config)
            .connect_lazy(database_url)
            .map_err(|e| Error::Storage(format!("Invalid database url: {}", e)))?;
        Ok(Self {
            hooks: DbHookDispatcher::shared(pool.clone()),
            pool,
            sign_in_experience_cache: Default::default(),
            secrets: Arc::new(SecretBox::disabled()),
            audit_chain_lock_timeout_secs: audit::DEFAULT_CHAIN_LOCK_TIMEOUT_SECS,
        })
    }

    /// Replace the hook dispatcher (default: `DbHookDispatcher`). Every `audit()` store made
    /// afterwards reports to it.
    pub fn with_hook_dispatcher(mut self, hooks: Arc<dyn HookDispatcher>) -> Self {
        self.hooks = hooks;
        self
    }

    /// How long an audit write waits for the audit chain head before it fails (default 5 s).
    /// Only the test harness changes it.
    pub fn with_audit_chain_lock_timeout_secs(mut self, secs: u64) -> Self {
        self.audit_chain_lock_timeout_secs = secs;
        self
    }

    /// Install the master keys used for secrets at rest (default: none, values pass through).
    pub fn with_secret_box(mut self, secrets: Arc<SecretBox>) -> Self {
        self.secrets = secrets;
        self
    }

    /// The installed master keys.
    pub fn secret_box(&self) -> &Arc<SecretBox> {
        &self.secrets
    }

    /// Signing keys: the sealed private halves and their lifecycle.
    pub fn signing_keys(&self) -> signing_keys::SigningKeyStore {
        signing_keys::SigningKeyStore::new(self.pool.clone())
    }

    /// Which sessions each IdP identity has, for single logout.
    pub fn sso_idp_sessions(&self) -> sso_idp_sessions::SsoIdpSessionStore {
        sso_idp_sessions::SsoIdpSessionStore::new(self.pool.clone())
    }

    /// SAML service-provider keys: the sealed private halves and their lifecycle.
    pub fn saml_sp_keys(&self) -> saml_sp_keys::SamlSpKeyStore {
        saml_sp_keys::SamlSpKeyStore::new(self.pool.clone())
    }

    /// Global roles, organization scopes and the organization role template (operator-managed).
    pub fn access_catalog(&self) -> access_catalog::AccessCatalogStore {
        access_catalog::AccessCatalogStore::new(self.pool.clone())
    }

    /// The scopes a key or a machine app may hold.
    pub fn developer_scopes(&self) -> developer_scopes::DeveloperScopeStore {
        developer_scopes::DeveloperScopeStore::new(self.pool.clone())
    }

    /// Organization API keys.
    pub fn management_keys(&self) -> management_keys::ManagementKeyStore {
        management_keys::ManagementKeyStore::new(self.pool.clone())
    }

    pub fn org_api_keys(&self) -> org_api_keys::OrgApiKeyStore {
        org_api_keys::OrgApiKeyStore::new(self.pool.clone())
    }

    /// Setup links and their portal sessions.
    pub fn scim(&self) -> scim::ScimStore {
        scim::ScimStore::new(self.pool.clone())
    }

    pub fn setup_links(&self) -> setup_links::SetupLinkStore {
        setup_links::SetupLinkStore::new(self.pool.clone())
    }

    /// Machine apps and their credentials.
    pub fn machine_apps(&self) -> machine_apps::MachineAppStore {
        machine_apps::MachineAppStore::new(self.pool.clone())
    }

    /// One JWT template per application.
    pub fn jwt_templates(&self) -> jwt_templates::JwtTemplateStore {
        jwt_templates::JwtTemplateStore::new(self.pool.clone())
    }

    pub fn secrets(&self) -> SecretsStore {
        SecretsStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }

    /// Open a transaction for the `_in` store variants (`create_in`, `add_member_in`, ...), so
    /// several stores write in one commit: `let mut tx = storage.begin().await?;
    /// storage.users().create_in(&mut tx, &user).await?; tx.commit()`.
    pub async fn begin(&self) -> Result<sqlx::Transaction<'static, sqlx::Postgres>> {
        self.pool
            .begin()
            .await
            .map_err(|e| lullaby_common::Error::Storage(format!("begin transaction: {e}")))
    }

    pub fn users(&self) -> UserStore {
        UserStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }
    /// Metadata, suspension reasons, invitations and the user export.
    pub fn user_admin(&self) -> UserAdminStore {
        UserAdminStore::new(self.pool.clone())
    }
    /// Console analytics time series.
    pub fn analytics(&self) -> AnalyticsStore {
        AnalyticsStore::new(self.pool.clone())
    }
    pub fn sessions(&self) -> SessionStore {
        SessionStore::new(self.pool.clone())
    }
    pub fn social(&self) -> SocialStore {
        SocialStore::new(self.pool.clone())
    }
    /// SSO links: which account an IdP subject is in an organization.
    pub fn sso_links(&self) -> SsoLinkStore {
        SsoLinkStore::new(self.pool.clone())
    }
    /// Certificate-expiry notices sent.
    pub fn sso_cert_notices(&self) -> SsoCertNoticeStore {
        SsoCertNoticeStore::new(self.pool.clone())
    }
    /// Drafts of an organization's SSO connection.
    pub fn sso_drafts(&self) -> SsoDraftStore {
        SsoDraftStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }
    /// Changes of an organization's IdP key and their carry-over.
    pub fn sso_key_changes(&self) -> SsoKeyChangeStore {
        SsoKeyChangeStore::new(self.pool.clone())
    }
    /// Results of test sign-ins of an organization's SSO connection.
    pub fn sso_tests(&self) -> SsoTestStore {
        SsoTestStore::new(self.pool.clone())
    }
    /// The one-time handoff a finished SSO sign-in leaves for the browser.
    pub fn sso_handoffs(&self) -> SsoHandoffStore {
        SsoHandoffStore::new(self.pool.clone())
    }
    /// The pending first-link proof of an SSO sign-in.
    pub fn sso_link_pending(&self) -> SsoLinkPendingStore {
        SsoLinkPendingStore::new(self.pool.clone())
    }
    pub fn upstream_providers(&self) -> UpstreamProviderStore {
        UpstreamProviderStore::new(self.pool.clone())
    }
    pub fn credentials(&self) -> CredentialStore {
        CredentialStore::new(self.pool.clone())
    }
    pub fn clients(&self) -> ClientStore {
        ClientStore::new(self.pool.clone())
    }
    pub fn codes(&self) -> CodeStore {
        CodeStore::new(self.pool.clone())
    }
    pub fn tokens(&self) -> TokenStore {
        TokenStore::new(self.pool.clone())
    }
    pub fn audit(&self) -> AuditStore {
        AuditStore::new(self.pool.clone())
            .with_hooks(Arc::clone(&self.hooks))
            .with_chain_lock_timeout_secs(self.audit_chain_lock_timeout_secs)
    }
    pub fn account_deletion(&self) -> AccountDeletionStore {
        AccountDeletionStore::new(self.pool.clone())
    }
    pub fn verification(&self) -> VerificationStore {
        VerificationStore::new(self.pool.clone())
    }
    pub fn one_time_tokens(&self) -> OneTimeTokenStore {
        OneTimeTokenStore::new(self.pool.clone())
    }
    pub fn consent(&self) -> ConsentStore {
        ConsentStore::new(self.pool.clone())
    }
    /// Privacy consent records (notices, grants, withdrawal); not the OAuth `consent()` store.
    pub fn privacy_consents(&self) -> PrivacyConsentStore {
        PrivacyConsentStore::new(self.pool.clone())
    }
    pub fn incidents(&self) -> IncidentStore {
        IncidentStore::new(self.pool.clone())
    }
    pub fn rights_requests(&self) -> RightsRequestStore {
        RightsRequestStore::new(self.pool.clone())
    }
    pub fn custom_roles(&self) -> org_custom_roles::CustomRoleStore {
        org_custom_roles::CustomRoleStore::new(self.pool.clone())
    }

    pub fn organizations(&self) -> OrganizationStore {
        OrganizationStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }
    pub fn device_codes(&self) -> DeviceCodeStore {
        DeviceCodeStore::new(self.pool.clone())
    }
    pub fn groups(&self) -> GroupStore {
        GroupStore::new(self.pool.clone())
    }
    pub fn lockout(&self) -> LockoutStore {
        LockoutStore::new(self.pool.clone())
    }
    pub fn rbac(&self) -> RbacStore {
        RbacStore::new(self.pool.clone())
    }
    pub fn recovery(&self) -> RecoveryStore {
        RecoveryStore::new(self.pool.clone())
    }
    pub fn retention(&self) -> RetentionStore {
        RetentionStore::new(self.pool.clone())
    }
    pub fn erasure(&self) -> ErasureStore {
        ErasureStore::new(self.pool.clone())
    }
    pub fn merges(&self) -> MergeStore {
        MergeStore::new(self.pool.clone())
    }
    pub fn log_streams(&self) -> log_streams::LogStreamStore {
        log_streams::LogStreamStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }

    /// The email and SMS providers saved in the console, and the last delivery outcomes.
    pub fn branding(&self) -> branding::BrandingStore {
        branding::BrandingStore::new(self.pool.clone())
    }
    pub fn messaging(&self) -> messaging::MessagingStore {
        messaging::MessagingStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }
    pub fn webhooks(&self) -> WebhookStore {
        WebhookStore::new(self.pool.clone(), Arc::clone(&self.secrets))
    }
    pub fn passkeys(&self) -> PasskeyStore {
        PasskeyStore::new(self.pool.clone())
    }
    pub fn sign_in_experience(&self) -> SignInExperienceStore {
        SignInExperienceStore::new(self.pool.clone(), self.sign_in_experience_cache.clone())
    }
    pub fn step_up_proofs(&self) -> StepUpProofStore {
        StepUpProofStore::new(self.pool.clone())
    }
    pub fn authz_outbox(&self) -> authz_outbox::AuthzOutboxStore {
        authz_outbox::AuthzOutboxStore::new(self.pool.clone())
    }
    pub fn directory(&self) -> DirectoryStore {
        DirectoryStore::new(self.pool.clone())
    }
}
