-- Lullaby's database schema and the data it starts with.
--
-- This is the baseline: it creates every table, index, constraint, function and trigger of the
-- current schema, then seeds the few rows the service needs to run. Later changes go in new
-- numbered files next to it (002_<what>.sql, 003_...), applied in order at startup; a file is
-- never edited once it has shipped. See docs/src/reference/database.md.
--
-- Tables are grouped by area. Foreign keys are declared with their table, so a table always
-- comes after the tables it references.

CREATE EXTENSION IF NOT EXISTS "uuid-ossp";


-- ================================================================================================
-- Accounts
-- People, their sign-in identifiers, profile metadata and account state.
-- ================================================================================================

CREATE TABLE users (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    email text NOT NULL,
    email_verified boolean DEFAULT false NOT NULL,
    phone text,
    phone_verified boolean DEFAULT false NOT NULL,
    password_hash text DEFAULT '' NOT NULL,
    name text,
    avatar_url text,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    last_login timestamptz,
    failed_login_attempts integer DEFAULT 0 NOT NULL,
    locked_until timestamptz,
    status text DEFAULT 'active' NOT NULL,
    role text DEFAULT 'user' NOT NULL,
    totp_secret text,
    totp_enabled boolean DEFAULT false NOT NULL,
    backup_codes jsonb DEFAULT '[]' NOT NULL,
    webauthn_credentials jsonb DEFAULT '[]' NOT NULL,
    password_history jsonb DEFAULT '[]' NOT NULL,
    password_changed_at timestamptz,
    accepted_terms_at timestamptz,
    accepted_privacy_at timestamptz,
    recovery_email text,
    recovery_email_verified boolean DEFAULT false NOT NULL,
    security_alerts jsonb DEFAULT '{"new_device_login": true, "password_changed": true, "new_app_authorized": true, "two_factor_changed": true}' NOT NULL,
    must_reset_password boolean DEFAULT false NOT NULL,
    has_password boolean DEFAULT false NOT NULL,
    passkey_count integer DEFAULT 0 NOT NULL,
    is_minor boolean DEFAULT false NOT NULL,
    guardian_user_id uuid,
    erasure_pending boolean DEFAULT false NOT NULL,
    authz_version bigint DEFAULT 0 NOT NULL,
    totp_last_step bigint,
    totp_enrolled_at timestamptz,
    totp_enrolled_amr text[],
    managed_by_org_id uuid,
    totp_enrolled_sso_org_id uuid,
    totp_enrolled_via_factor text,
    totp_enrolled_via_enrol_token boolean DEFAULT false NOT NULL,
    totp_pending_at timestamptz,
    totp_pending_proven boolean DEFAULT false NOT NULL,
    CONSTRAINT users_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_users_created_at ON users (created_at);
CREATE INDEX idx_users_totp_enabled ON users (id) WHERE totp_enabled;
CREATE UNIQUE INDEX idx_users_email ON users (lower(email));
CREATE UNIQUE INDEX idx_users_phone ON users (phone) WHERE (phone IS NOT NULL);

CREATE TABLE user_credentials (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    credential_type text NOT NULL,
    identifier text NOT NULL,
    identifier_normalized text NOT NULL,
    is_verified boolean DEFAULT false NOT NULL,
    verified_at timestamptz,
    is_primary boolean DEFAULT false NOT NULL,
    metadata jsonb DEFAULT '{}' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    detached_at timestamptz,
    attached_amr text[],
    attached_sso_org_id uuid,
    attached_proof text,
    attached_via_factor text,
    CONSTRAINT user_credentials_attached_proof_check CHECK (attached_proof IN ('sms_signup', 'password', 'phone', 'email', 'none', 'legacy')),
    CONSTRAINT valid_credential_type CHECK (credential_type IN ('phone', 'email', 'passkey', 'sso', 'password')),
    CONSTRAINT user_credentials_pkey PRIMARY KEY (id),
    CONSTRAINT user_credentials_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_credentials_lookup ON user_credentials (credential_type, identifier_normalized) WHERE (detached_at IS NULL);
CREATE INDEX idx_credentials_user ON user_credentials (user_id);
CREATE UNIQUE INDEX idx_credentials_unique_active ON user_credentials (credential_type, identifier_normalized) WHERE ((is_verified = true) AND (detached_at IS NULL));

CREATE TABLE user_metadata (
    user_id uuid NOT NULL,
    public_metadata jsonb DEFAULT '{}' NOT NULL,
    private_metadata jsonb DEFAULT '{}' NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    updated_by uuid,
    CONSTRAINT user_metadata_private_metadata_check CHECK (jsonb_typeof(private_metadata) = 'object'),
    CONSTRAINT user_metadata_public_metadata_check CHECK (jsonb_typeof(public_metadata) = 'object'),
    CONSTRAINT user_metadata_pkey PRIMARY KEY (user_id),
    CONSTRAINT user_metadata_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE user_suspensions (
    user_id uuid NOT NULL,
    reason text NOT NULL,
    set_by uuid,
    set_at timestamptz DEFAULT now() NOT NULL,
    source text DEFAULT 'admin' NOT NULL,
    org_id uuid,
    CONSTRAINT user_suspensions_reason_check CHECK ((char_length(reason) >= 1) AND (char_length(reason) <= 500)),
    CONSTRAINT user_suspensions_source_check CHECK (source IN ('admin', 'directory')),
    CONSTRAINT user_suspensions_pkey PRIMARY KEY (user_id),
    CONSTRAINT user_suspensions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE email_verifications (
    token text NOT NULL,
    user_id uuid NOT NULL,
    email text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    used boolean DEFAULT false NOT NULL,
    CONSTRAINT email_verifications_pkey PRIMARY KEY (token)
);
CREATE INDEX idx_email_verify_expires ON email_verifications (expires_at);
CREATE INDEX idx_email_verify_user ON email_verifications (user_id);

CREATE TABLE password_resets (
    token_hash text NOT NULL,
    user_id uuid NOT NULL,
    email text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    used boolean DEFAULT false NOT NULL,
    ip_address text,
    user_agent text,
    CONSTRAINT password_resets_pkey PRIMARY KEY (token_hash)
);
CREATE INDEX idx_pw_reset_expires ON password_resets (expires_at);
CREATE INDEX idx_pw_reset_user ON password_resets (user_id);

CREATE TABLE credential_changes (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    credential_id uuid,
    change_type text NOT NULL,
    old_value text,
    new_value text,
    reason text,
    performed_by uuid,
    ip_address text,
    user_agent text,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT credential_changes_pkey PRIMARY KEY (id),
    CONSTRAINT credential_changes_credential_id_fkey FOREIGN KEY (credential_id) REFERENCES user_credentials(id),
    CONSTRAINT credential_changes_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_credential_changes_ts ON credential_changes (created_at DESC);
CREATE INDEX idx_credential_changes_user ON credential_changes (user_id);

CREATE TABLE identity_redirects (
    old_id uuid NOT NULL,
    new_id uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT identity_redirects_pkey PRIMARY KEY (old_id),
    CONSTRAINT identity_redirects_new_id_fkey FOREIGN KEY (new_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE account_merges (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    survivor_id uuid NOT NULL,
    donor_id uuid NOT NULL,
    initiated_by text NOT NULL,
    admin_id uuid,
    credentials_moved integer DEFAULT 0 NOT NULL,
    records_migrated jsonb DEFAULT '{}' NOT NULL,
    donor_snapshot jsonb,
    status text DEFAULT 'completed' NOT NULL,
    rolled_back_at timestamptz,
    rollback_reason text,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT account_merges_pkey PRIMARY KEY (id),
    CONSTRAINT account_merges_survivor_id_fkey FOREIGN KEY (survivor_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_merges_donor ON account_merges (donor_id);
CREATE INDEX idx_merges_survivor ON account_merges (survivor_id);

-- ================================================================================================
-- Sign-in protection
-- Lockouts, sign-in history and known places, and short-lived ceremony state.
-- ================================================================================================

CREATE TABLE account_lockouts (
    user_id uuid NOT NULL,
    consecutive_lockouts integer DEFAULT 0 NOT NULL,
    last_lockout_at timestamptz,
    last_failed_at timestamptz,
    total_failed_attempts integer DEFAULT 0 NOT NULL,
    CONSTRAINT account_lockouts_pkey PRIMARY KEY (user_id),
    CONSTRAINT account_lockouts_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE login_attempts (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid,
    email text NOT NULL,
    success boolean NOT NULL,
    failure_reason text,
    ip_address text DEFAULT '' NOT NULL,
    user_agent text DEFAULT '' NOT NULL,
    country text,
    city text,
    "timestamp" timestamptz DEFAULT now() NOT NULL,
    two_factor_used text,
    device_name text,
    device_type text,
    os text,
    browser text,
    login_method text,
    client_id text,
    app_source text,
    country_code text,
    device_key text,
    CONSTRAINT login_attempts_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_login_attempts_app_source ON login_attempts (app_source) WHERE (app_source IS NOT NULL);
CREATE INDEX idx_login_attempts_device_key ON login_attempts (device_key, "timestamp" DESC) WHERE (device_key IS NOT NULL);
CREATE INDEX idx_login_attempts_failed ON login_attempts (user_id, success, "timestamp") WHERE (success = false);
CREATE INDEX idx_login_attempts_login_method ON login_attempts (login_method) WHERE (login_method IS NOT NULL);
CREATE INDEX idx_login_attempts_success_ts ON login_attempts ("timestamp", user_id) WHERE (success AND (user_id IS NOT NULL));
CREATE INDEX idx_login_attempts_ts ON login_attempts ("timestamp" DESC);
CREATE INDEX idx_login_attempts_user_success_ts ON login_attempts (user_id, success, "timestamp" DESC);
CREATE INDEX idx_login_user ON login_attempts (user_id) WHERE (user_id IS NOT NULL);

CREATE TABLE user_known_ips (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    ip_address text NOT NULL,
    first_seen timestamptz DEFAULT now() NOT NULL,
    last_seen timestamptz DEFAULT now() NOT NULL,
    login_count integer DEFAULT 1 NOT NULL,
    is_trusted boolean DEFAULT false NOT NULL,
    user_agent text,
    country text,
    city text,
    CONSTRAINT user_known_ips_pkey PRIMARY KEY (id),
    CONSTRAINT user_known_ips_user_id_ip_address_key UNIQUE (user_id, ip_address),
    CONSTRAINT user_known_ips_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_known_ips_user ON user_known_ips (user_id);
CREATE INDEX idx_user_known_ips_last_seen ON user_known_ips (last_seen);

CREATE TABLE temp_data (
    key text NOT NULL,
    value text NOT NULL,
    expires_at bigint DEFAULT 0 NOT NULL,
    CONSTRAINT temp_data_pkey PRIMARY KEY (key)
);
CREATE INDEX idx_temp_expires ON temp_data (expires_at) WHERE (expires_at > 0);

-- ================================================================================================
-- Second factors and social sign-in
-- Passkeys, social and upstream OIDC identities, magic-link tokens.
-- ================================================================================================

CREATE TABLE passkeys (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    credential_id bytea NOT NULL,
    name text NOT NULL,
    passkey jsonb NOT NULL,
    aaguid bytea,
    user_verified boolean DEFAULT false NOT NULL,
    backup_eligible boolean DEFAULT false NOT NULL,
    backup_state boolean DEFAULT false NOT NULL,
    transports jsonb,
    platform text,
    created_at timestamptz DEFAULT now() NOT NULL,
    last_used_at timestamptz,
    enrolled_amr text[],
    enrolled_sso_org_id uuid,
    enrolled_via_factor text,
    enrolled_via_enrol_token boolean DEFAULT false NOT NULL,
    CONSTRAINT passkeys_pkey PRIMARY KEY (id),
    CONSTRAINT passkeys_credential_id_key UNIQUE (credential_id),
    CONSTRAINT passkeys_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_passkeys_user_id ON passkeys (user_id);

CREATE TABLE upstream_providers (
    id text NOT NULL,
    display_name text NOT NULL,
    kind text DEFAULT 'oidc' NOT NULL,
    issuer text NOT NULL,
    client_id text NOT NULL,
    client_secret_ref text,
    scopes text[] DEFAULT '{openid,profile,email}'::text[] NOT NULL,
    use_pkce boolean DEFAULT true NOT NULL,
    auto_link boolean DEFAULT false NOT NULL,
    auto_onboarding boolean DEFAULT true NOT NULL,
    trust_email boolean DEFAULT false NOT NULL,
    allowed_domains text[],
    enabled boolean DEFAULT true NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT upstream_provider_id_format CHECK (id ~ '^[a-z][a-z0-9-]{0,39}$'),
    CONSTRAINT upstream_provider_kind CHECK (kind = 'oidc'),
    CONSTRAINT upstream_provider_secret_ref CHECK ((client_secret_ref IS NULL) OR (client_secret_ref ~ '^UPSTREAM_SECRET_[A-Z0-9_]{1,64}$')),
    CONSTRAINT upstream_providers_pkey PRIMARY KEY (id)
);

CREATE TABLE social_accounts (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    provider text NOT NULL,
    provider_user_id text NOT NULL,
    email text,
    name text,
    avatar_url text,
    raw_claims jsonb DEFAULT '{}' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT valid_social_provider CHECK (provider ~ '^[a-z][a-z0-9-]{0,39}$'),
    CONSTRAINT social_accounts_pkey PRIMARY KEY (id),
    CONSTRAINT social_accounts_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_social_accounts_email ON social_accounts (provider, email);
CREATE INDEX idx_social_accounts_user ON social_accounts (user_id);
CREATE UNIQUE INDEX idx_social_accounts_provider_sub ON social_accounts (provider, provider_user_id);
CREATE UNIQUE INDEX idx_social_accounts_user_provider ON social_accounts (user_id, provider) WHERE (provider = ANY (ARRAY['google'::text, 'apple'::text]));

CREATE TABLE social_login_states (
    id text NOT NULL,
    provider text NOT NULL,
    oauth_params jsonb DEFAULT '{}' NOT NULL,
    nonce text,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT valid_social_state_provider CHECK (provider IN ('google', 'apple')),
    CONSTRAINT social_login_states_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_social_login_states_expiry ON social_login_states (expires_at);

CREATE TABLE one_time_tokens (
    id uuid NOT NULL,
    token_hash text NOT NULL,
    email text NOT NULL,
    purpose text NOT NULL,
    client_id text,
    app_source text,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz,
    request_ip_hash text,
    CONSTRAINT one_time_tokens_purpose_check CHECK (purpose IN ('sign_in', 'sign_up')),
    CONSTRAINT one_time_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT one_time_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX idx_one_time_tokens_email_created ON one_time_tokens (email, created_at);

-- ================================================================================================
-- Account recovery
-- The recovery ladder: contacts, attempts, cancel links and factor-removal holds.
-- ================================================================================================

CREATE TABLE recovery_contacts (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    contact_user_id uuid,
    contact_phone text NOT NULL,
    contact_name text NOT NULL,
    relationship text NOT NULL,
    is_active boolean DEFAULT true NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT recovery_contacts_pkey PRIMARY KEY (id),
    CONSTRAINT max_recovery_contacts UNIQUE (user_id, contact_phone),
    CONSTRAINT recovery_contacts_contact_user_id_fkey FOREIGN KEY (contact_user_id) REFERENCES users(id) ON DELETE SET NULL,
    CONSTRAINT recovery_contacts_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_recovery_contacts_user ON recovery_contacts (user_id) WHERE (is_active = true);

CREATE TABLE recovery_attempts (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    method text NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    cooling_until timestamptz,
    verification_data jsonb,
    reviewed_by uuid,
    review_notes text,
    ip_address text,
    user_agent text,
    created_at timestamptz DEFAULT now() NOT NULL,
    resolved_at timestamptz,
    proofs text[] DEFAULT '{}'::text[] NOT NULL,
    expires_at timestamptz,
    reset_token_hash text,
    consumed_at timestamptz,
    CONSTRAINT recovery_attempts_pkey PRIMARY KEY (id),
    CONSTRAINT recovery_attempts_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_recovery_attempts_pending ON recovery_attempts (status) WHERE (status = 'pending'::text);
CREATE INDEX idx_recovery_attempts_user ON recovery_attempts (user_id);
CREATE UNIQUE INDEX idx_recovery_attempts_reset_token ON recovery_attempts (reset_token_hash) WHERE (reset_token_hash IS NOT NULL);

CREATE TABLE recovery_cancel_tokens (
    token_hash text NOT NULL,
    user_id uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT recovery_cancel_tokens_pkey PRIMARY KEY (token_hash),
    CONSTRAINT recovery_cancel_tokens_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_recovery_cancel_tokens_user ON recovery_cancel_tokens (user_id);

CREATE TABLE recovery_factor_holds (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    execute_after timestamptz NOT NULL,
    cancelled_at timestamptz,
    cancel_reason text,
    executed_at timestamptz,
    CONSTRAINT recovery_factor_holds_pkey PRIMARY KEY (id),
    CONSTRAINT recovery_factor_holds_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_recovery_factor_holds_due ON recovery_factor_holds (execute_after) WHERE ((cancelled_at IS NULL) AND (executed_at IS NULL));
CREATE UNIQUE INDEX idx_recovery_factor_holds_active ON recovery_factor_holds (user_id) WHERE ((cancelled_at IS NULL) AND (executed_at IS NULL));

-- ================================================================================================
-- Applications and tokens
-- OAuth clients, keys, JWT templates, codes, sessions, step-up proofs and tokens.
-- ================================================================================================

CREATE TABLE oauth_clients (
    id text NOT NULL,
    secret_hash text,
    name text NOT NULL,
    redirect_uris jsonb DEFAULT '[]' NOT NULL,
    scopes jsonb DEFAULT '[]' NOT NULL,
    client_type text DEFAULT 'public' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    logo_url text,
    description text,
    privacy_policy_url text,
    terms_url text,
    first_party boolean DEFAULT false NOT NULL,
    allowed_origins jsonb DEFAULT '[]' NOT NULL,
    primary_color text,
    background_color text,
    accent_color text,
    custom_css_url text,
    favicon_url text,
    login_message text,
    login_methods jsonb DEFAULT '["phone_otp"]',
    max_sessions_per_user integer DEFAULT 5,
    require_pkce boolean DEFAULT false NOT NULL,
    rotate_refresh_tokens boolean DEFAULT true NOT NULL,
    access_token_ttl_secs integer,
    refresh_inactivity_ttl_secs integer,
    refresh_absolute_ttl_secs integer,
    native boolean DEFAULT false NOT NULL,
    CONSTRAINT oauth_clients_pkey PRIMARY KEY (id)
);

CREATE TABLE jwt_templates (
    client_id text NOT NULL,
    claims jsonb NOT NULL,
    version integer DEFAULT 1 NOT NULL,
    updated_by uuid,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT jwt_templates_claims_check CHECK (octet_length((claims)::text) <= 4096),
    CONSTRAINT jwt_templates_pkey PRIMARY KEY (client_id),
    CONSTRAINT jwt_templates_client_id_fkey FOREIGN KEY (client_id) REFERENCES oauth_clients(id) ON DELETE CASCADE
);

CREATE TABLE developer_scopes (
    name text NOT NULL,
    description text DEFAULT '' NOT NULL,
    created_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    retired_at timestamptz,
    CONSTRAINT developer_scopes_name_check CHECK (name ~ '^[a-z][a-z0-9_]*(:[a-z0-9_]+){1,3}$'),
    CONSTRAINT developer_scopes_pkey PRIMARY KEY (name)
);

CREATE TABLE signing_keys (
    kid text NOT NULL,
    alg text DEFAULT 'RS256' NOT NULL,
    private_sealed text,
    status text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    created_by uuid,
    activate_at timestamptz,
    activated_at timestamptz,
    retired_at timestamptz,
    verify_until timestamptz,
    revoked_at timestamptz,
    revoked_reason text,
    CONSTRAINT signing_keys_alg_check CHECK (alg = 'RS256'),
    CONSTRAINT signing_keys_kid_check CHECK (kid ~ '^[0-9a-f]{16}$'),
    CONSTRAINT signing_keys_revoked_reason_check CHECK (char_length(revoked_reason) <= 500),
    CONSTRAINT signing_keys_status_check CHECK (status IN ('pending', 'active', 'retired', 'expired', 'revoked')),
    CONSTRAINT signing_keys_pkey PRIMARY KEY (kid)
);
CREATE UNIQUE INDEX uq_signing_keys_active ON signing_keys ((true)) WHERE (status = 'active'::text);
CREATE UNIQUE INDEX uq_signing_keys_pending ON signing_keys ((true)) WHERE (status = 'pending'::text);

CREATE TABLE signing_key_epoch (
    id boolean DEFAULT true NOT NULL,
    epoch bigint DEFAULT 0 NOT NULL,
    CONSTRAINT signing_key_epoch_id_check CHECK (id),
    CONSTRAINT signing_key_epoch_pkey PRIMARY KEY (id)
);

CREATE TABLE secret_key_versions (
    kid text NOT NULL,
    activated_at timestamptz DEFAULT now() NOT NULL,
    retired_at timestamptz,
    CONSTRAINT secret_key_versions_pkey PRIMARY KEY (kid)
);

CREATE TABLE authorization_codes (
    code text NOT NULL,
    client_id text NOT NULL,
    user_id uuid NOT NULL,
    redirect_uri text NOT NULL,
    scopes jsonb DEFAULT '[]' NOT NULL,
    code_challenge text,
    code_challenge_method text,
    nonce text,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    used boolean DEFAULT false NOT NULL,
    amr text[] DEFAULT '{}'::text[] NOT NULL,
    acr text,
    auth_time timestamptz,
    sso_org_id uuid,
    CONSTRAINT authorization_codes_pkey PRIMARY KEY (code)
);
CREATE INDEX idx_auth_codes_expires ON authorization_codes (expires_at);

CREATE TABLE device_codes (
    device_code text NOT NULL,
    user_code text NOT NULL,
    client_id text NOT NULL,
    scopes jsonb DEFAULT '[]' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    interval_secs integer DEFAULT 5 NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    user_id uuid,
    CONSTRAINT device_codes_pkey PRIMARY KEY (device_code)
);
CREATE INDEX idx_device_codes_expires ON device_codes (expires_at);
CREATE UNIQUE INDEX idx_device_user_code ON device_codes (upper(user_code));

CREATE TABLE sessions (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    refresh_token_hash text NOT NULL,
    user_agent text,
    ip_address text,
    created_at timestamptz DEFAULT now() NOT NULL,
    last_used timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    device_fingerprint text,
    family_id uuid,
    rotated_at timestamptz,
    is_revoked boolean DEFAULT false NOT NULL,
    device_name text,
    device_type text,
    os text,
    browser text,
    country text,
    country_code text,
    city text,
    org_id uuid,
    org_type text,
    app_source text,
    client_id text,
    rotation_count integer DEFAULT 0 NOT NULL,
    absolute_expires_at timestamptz,
    browser_secret_hash text,
    auth_amr text[],
    auth_acr text,
    auth_time timestamptz,
    sso_org_id uuid,
    org_cap_at timestamptz,
    org_idle_secs integer,
    auth_factor_ref text,
    native boolean DEFAULT false NOT NULL,
    CONSTRAINT sessions_pkey PRIMARY KEY (id),
    CONSTRAINT sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_sessions_client_id ON sessions (client_id) WHERE (client_id IS NOT NULL);
CREATE INDEX idx_sessions_expires ON sessions (expires_at);
CREATE INDEX idx_sessions_family ON sessions (family_id) WHERE (family_id IS NOT NULL);
CREATE INDEX idx_sessions_org ON sessions (org_id) WHERE (org_id IS NOT NULL);
CREATE INDEX idx_sessions_refresh_hash ON sessions (refresh_token_hash);
CREATE INDEX idx_sessions_sso_org_user ON sessions (sso_org_id, user_id) WHERE (sso_org_id IS NOT NULL);
CREATE INDEX idx_sessions_user ON sessions (user_id);
CREATE INDEX idx_sessions_user_app ON sessions (user_id, app_source, created_at) WHERE (is_revoked = false);
CREATE UNIQUE INDEX idx_sessions_browser_secret_hash ON sessions (browser_secret_hash) WHERE (browser_secret_hash IS NOT NULL);

CREATE TABLE session_refresh_spent (
    token_hash text NOT NULL,
    session_id uuid NOT NULL,
    family_id uuid,
    spent_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT session_refresh_spent_pkey PRIMARY KEY (token_hash),
    CONSTRAINT session_refresh_spent_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX idx_session_refresh_spent_session ON session_refresh_spent (session_id);

CREATE TABLE step_up_proofs (
    token_hash text NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    purpose text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    used_at timestamptz,
    method text,
    sso_org_id uuid,
    anchor_org_id uuid,
    CONSTRAINT step_up_proofs_pkey PRIMARY KEY (token_hash),
    CONSTRAINT step_up_proofs_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT step_up_proofs_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE tokens (
    token_hash text NOT NULL,
    token_type text NOT NULL,
    client_id text NOT NULL,
    user_id uuid NOT NULL,
    scopes jsonb DEFAULT '[]' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked boolean DEFAULT false NOT NULL,
    CONSTRAINT tokens_pkey PRIMARY KEY (token_hash)
);
CREATE INDEX idx_tokens_expires ON tokens (expires_at) WHERE (revoked = false);
CREATE INDEX idx_tokens_user ON tokens (user_id);

CREATE TABLE impersonation_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    impersonator_id uuid NOT NULL,
    target_user_id uuid NOT NULL,
    reason text NOT NULL,
    org_id uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    ended_at timestamptz,
    end_reason text,
    ip_address inet NOT NULL,
    user_agent text NOT NULL,
    access_token_jti uuid NOT NULL,
    CONSTRAINT impersonation_max_duration CHECK (expires_at <= (created_at + '01:00:00'::interval)),
    CONSTRAINT impersonation_not_self CHECK (impersonator_id <> target_user_id),
    CONSTRAINT impersonation_sessions_reason_check CHECK (char_length(reason) >= 10),
    CONSTRAINT impersonation_sessions_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_impersonation_sessions_active ON impersonation_sessions (ended_at) WHERE (ended_at IS NULL);
CREATE INDEX idx_impersonation_sessions_created ON impersonation_sessions (created_at);
CREATE INDEX idx_impersonation_sessions_impersonator ON impersonation_sessions (impersonator_id);
CREATE INDEX idx_impersonation_sessions_target ON impersonation_sessions (target_user_id);

-- ================================================================================================
-- Sign-in experience
-- The single row of hosted sign-in settings.
-- ================================================================================================

CREATE TABLE sign_in_experience (
    id smallint NOT NULL,
    sign_in jsonb NOT NULL,
    sign_up jsonb NOT NULL,
    social jsonb NOT NULL,
    mfa jsonb NOT NULL,
    passkey_sign_in boolean DEFAULT true NOT NULL,
    password_policy jsonb NOT NULL,
    captcha jsonb NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    updated_by uuid,
    CONSTRAINT sign_in_experience_id_check CHECK (id = 1),
    CONSTRAINT sign_in_experience_pkey PRIMARY KEY (id)
);

-- ================================================================================================
-- Organizations
-- Organizations, domains, members, invitations and just-in-time joining.
-- ================================================================================================

CREATE TABLE organizations (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    name text NOT NULL,
    slug text NOT NULL,
    domains jsonb DEFAULT '[]' NOT NULL,
    sso_config jsonb,
    settings jsonb DEFAULT '{}' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    owner_id uuid NOT NULL,
    is_mfa_required boolean DEFAULT false NOT NULL,
    kind text DEFAULT 'organization' NOT NULL,
    parent_id uuid,
    path text DEFAULT '' NOT NULL,
    custom_data jsonb DEFAULT '{}' NOT NULL,
    branding jsonb DEFAULT '{}' NOT NULL,
    status text DEFAULT 'active' NOT NULL,
    private_metadata jsonb DEFAULT '{}' NOT NULL,
    archived_at timestamptz,
    archived_by uuid,
    enterprise_started_at timestamptz,
    sso_config_version bigint DEFAULT 0 NOT NULL,
    sso_version_seq bigint DEFAULT 0 NOT NULL,
    sso_approved_at timestamptz,
    sso_approved_by uuid,
    CONSTRAINT organizations_kind_check CHECK (kind IN ('organization', 'department', 'team')),
    CONSTRAINT organizations_status_check CHECK (status IN ('active', 'suspended', 'archived')),
    CONSTRAINT organizations_pkey PRIMARY KEY (id),
    CONSTRAINT organizations_slug_key UNIQUE (slug),
    CONSTRAINT organizations_parent_id_fkey FOREIGN KEY (parent_id) REFERENCES organizations(id) ON DELETE RESTRICT
);
CREATE INDEX idx_org_parent ON organizations (parent_id);
CREATE INDEX idx_org_path ON organizations (path text_pattern_ops);
CREATE INDEX idx_org_slug ON organizations (slug);
ALTER TABLE impersonation_sessions ADD CONSTRAINT impersonation_sessions_org_id_fkey FOREIGN KEY (org_id) REFERENCES organizations(id);
ALTER TABLE users ADD CONSTRAINT users_managed_by_org_id_fkey FOREIGN KEY (managed_by_org_id) REFERENCES organizations(id) ON DELETE SET NULL;

CREATE TABLE org_domains (
    domain text NOT NULL,
    organization_id uuid NOT NULL,
    CONSTRAINT org_domains_pkey PRIMARY KEY (domain),
    CONSTRAINT org_domains_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE domain_verifications (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    organization_id uuid NOT NULL,
    domain text NOT NULL,
    verification_method text NOT NULL,
    verification_token text NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    verified_at timestamptz,
    created_at timestamptz DEFAULT now() NOT NULL,
    approved_at timestamptz,
    approved_by uuid,
    enforced boolean DEFAULT false NOT NULL,
    added_via_link uuid,
    CONSTRAINT domain_verifications_pkey PRIMARY KEY (id),
    CONSTRAINT domain_verifications_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_domver_org ON domain_verifications (organization_id);
CREATE UNIQUE INDEX uq_domain_verifications_verified ON domain_verifications (lower(domain)) WHERE verified;

CREATE TABLE organization_members (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text DEFAULT 'member' NOT NULL,
    sso_identity jsonb,
    joined_at timestamptz DEFAULT now() NOT NULL,
    last_sso_login timestamptz,
    roles jsonb DEFAULT '["member"]' NOT NULL,
    status text DEFAULT 'active' NOT NULL,
    invited_by uuid,
    suspended_source text,
    CONSTRAINT organization_members_status_check CHECK (status IN ('active', 'invited', 'suspended')),
    CONSTRAINT organization_members_suspended_source_check CHECK (suspended_source IN ('admin', 'directory')),
    CONSTRAINT organization_members_pkey PRIMARY KEY (id),
    CONSTRAINT organization_members_organization_id_user_id_key UNIQUE (organization_id, user_id),
    CONSTRAINT organization_members_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_orgmember_user ON organization_members (user_id);

CREATE TABLE organization_invitations (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    inviter_id uuid NOT NULL,
    invitee_identifier text NOT NULL,
    invitee_kind text NOT NULL,
    role_ids uuid[] NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    token_hash text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    accepted_user_id uuid,
    invitee_user_id uuid,
    custom_role_ids uuid[] DEFAULT '{}'::uuid[] NOT NULL,
    CONSTRAINT organization_invitations_invitee_kind_check CHECK (invitee_kind IN ('email', 'phone')),
    CONSTRAINT organization_invitations_status_check CHECK (status IN ('pending', 'accepted', 'expired', 'revoked')),
    CONSTRAINT organization_invitations_pkey PRIMARY KEY (id),
    CONSTRAINT organization_invitations_token_hash_key UNIQUE (token_hash),
    CONSTRAINT organization_invitations_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_org_invitations_org ON organization_invitations (organization_id);
CREATE UNIQUE INDEX uq_org_invitation_pending ON organization_invitations (organization_id, invitee_identifier) WHERE (status = 'pending'::text);

CREATE TABLE user_invitations (
    user_id uuid NOT NULL,
    channel text NOT NULL,
    invited_by uuid,
    invited_at timestamptz DEFAULT now() NOT NULL,
    last_sent_at timestamptz,
    send_count integer DEFAULT 0 NOT NULL,
    CONSTRAINT user_invitations_channel_check CHECK (channel IN ('email', 'phone')),
    CONSTRAINT user_invitations_pkey PRIMARY KEY (user_id),
    CONSTRAINT user_invitations_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE organization_jit_domains (
    organization_id uuid NOT NULL,
    email_domain text NOT NULL,
    verified boolean DEFAULT false NOT NULL,
    CONSTRAINT organization_jit_domains_email_domain_check CHECK (email_domain = lower(email_domain)),
    CONSTRAINT organization_jit_domains_pkey PRIMARY KEY (organization_id, email_domain),
    CONSTRAINT organization_jit_domains_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX uq_org_jit_domain_verified ON organization_jit_domains (email_domain) WHERE verified;

CREATE TABLE groups (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    name text NOT NULL,
    description text,
    avatar_url text,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    created_by uuid NOT NULL,
    CONSTRAINT groups_pkey PRIMARY KEY (id),
    CONSTRAINT groups_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE group_members (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    group_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role text DEFAULT 'member' NOT NULL,
    joined_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT group_members_pkey PRIMARY KEY (id),
    CONSTRAINT group_members_group_id_user_id_key UNIQUE (group_id, user_id),
    CONSTRAINT group_members_group_id_fkey FOREIGN KEY (group_id) REFERENCES groups(id) ON DELETE CASCADE,
    CONSTRAINT group_members_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_group_members_group ON group_members (group_id);
CREATE INDEX idx_group_members_user ON group_members (user_id);

-- ================================================================================================
-- Roles and scopes
-- Global roles, the organization role template and its scopes, custom roles.
-- ================================================================================================

CREATE TABLE roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    display_name text NOT NULL,
    description text,
    org_type text,
    is_default boolean DEFAULT false NOT NULL,
    is_system boolean DEFAULT true NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT roles_pkey PRIMARY KEY (id),
    CONSTRAINT roles_name_org_type_key UNIQUE (name, org_type)
);

CREATE TABLE permissions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    description text,
    category text DEFAULT '' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT permissions_pkey PRIMARY KEY (id),
    CONSTRAINT permissions_name_key UNIQUE (name)
);
CREATE INDEX idx_permissions_category ON permissions (category);

CREATE TABLE role_permissions (
    role_id uuid NOT NULL,
    permission_id uuid NOT NULL,
    CONSTRAINT role_permissions_pkey PRIMARY KEY (role_id, permission_id),
    CONSTRAINT role_permissions_permission_id_fkey FOREIGN KEY (permission_id) REFERENCES permissions(id) ON DELETE CASCADE,
    CONSTRAINT role_permissions_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);
CREATE INDEX idx_role_perms_role ON role_permissions (role_id);

CREATE TABLE user_global_roles (
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    granted_by uuid,
    granted_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT user_global_roles_pkey PRIMARY KEY (user_id, role_id),
    CONSTRAINT user_global_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT user_global_roles_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_user_global_roles_user ON user_global_roles (user_id);

CREATE TABLE organization_scopes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    name text NOT NULL,
    description text DEFAULT '' NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT organization_scopes_pkey PRIMARY KEY (id),
    CONSTRAINT organization_scopes_name_key UNIQUE (name)
);

CREATE TABLE organization_role_scopes (
    org_role_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    CONSTRAINT organization_role_scopes_pkey PRIMARY KEY (org_role_id, scope_id),
    CONSTRAINT organization_role_scopes_org_role_id_fkey FOREIGN KEY (org_role_id) REFERENCES roles(id) ON DELETE CASCADE,
    CONSTRAINT organization_role_scopes_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES organization_scopes(id) ON DELETE CASCADE
);
CREATE INDEX idx_org_role_scopes_scope ON organization_role_scopes (scope_id);

CREATE TABLE organization_member_roles (
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    role_id uuid NOT NULL,
    granted_by uuid,
    granted_at timestamptz DEFAULT now() NOT NULL,
    granted_via text DEFAULT 'manual' NOT NULL,
    CONSTRAINT organization_member_roles_granted_via_check CHECK (granted_via IN ('manual', 'idp')),
    CONSTRAINT organization_member_roles_pkey PRIMARY KEY (organization_id, user_id, role_id),
    CONSTRAINT organization_member_roles_organization_id_user_id_fkey FOREIGN KEY (organization_id, user_id) REFERENCES organization_members(organization_id, user_id) ON DELETE CASCADE,
    CONSTRAINT organization_member_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id)
);
CREATE INDEX idx_org_member_roles_user ON organization_member_roles (user_id);

CREATE TABLE organization_jit_roles (
    organization_id uuid NOT NULL,
    role_id uuid NOT NULL,
    CONSTRAINT organization_jit_roles_pkey PRIMARY KEY (organization_id, role_id),
    CONSTRAINT organization_jit_roles_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT organization_jit_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id) ON DELETE CASCADE
);

CREATE TABLE organization_custom_roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    slug text NOT NULL,
    display_name text NOT NULL,
    description text,
    version bigint DEFAULT 1 NOT NULL,
    created_by uuid,
    updated_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT organization_custom_roles_description_check CHECK (char_length(description) <= 300),
    CONSTRAINT organization_custom_roles_display_name_check CHECK ((char_length(display_name) >= 1) AND (char_length(display_name) <= 60)),
    CONSTRAINT organization_custom_roles_slug_check CHECK ((slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$') AND ((char_length(slug) >= 2) AND (char_length(slug) <= 40))),
    CONSTRAINT organization_custom_roles_pkey PRIMARY KEY (id),
    CONSTRAINT organization_custom_roles_organization_id_id_key UNIQUE (organization_id, id),
    CONSTRAINT organization_custom_roles_organization_id_slug_key UNIQUE (organization_id, slug),
    CONSTRAINT organization_custom_roles_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE organization_custom_role_scopes (
    custom_role_id uuid NOT NULL,
    scope_id uuid NOT NULL,
    CONSTRAINT organization_custom_role_scopes_pkey PRIMARY KEY (custom_role_id, scope_id),
    CONSTRAINT organization_custom_role_scopes_custom_role_id_fkey FOREIGN KEY (custom_role_id) REFERENCES organization_custom_roles(id) ON DELETE CASCADE,
    CONSTRAINT organization_custom_role_scopes_scope_id_fkey FOREIGN KEY (scope_id) REFERENCES organization_scopes(id) ON DELETE RESTRICT
);
CREATE INDEX idx_org_custom_role_scopes_scope ON organization_custom_role_scopes (scope_id);

CREATE TABLE organization_member_custom_roles (
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    custom_role_id uuid NOT NULL,
    granted_by uuid,
    granted_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT organization_member_custom_roles_pkey PRIMARY KEY (organization_id, user_id, custom_role_id),
    CONSTRAINT organization_member_custom_ro_organization_id_custom_role__fkey FOREIGN KEY (organization_id, custom_role_id) REFERENCES organization_custom_roles(organization_id, id) DEFERRABLE INITIALLY DEFERRED,
    CONSTRAINT organization_member_custom_roles_organization_id_user_id_fkey FOREIGN KEY (organization_id, user_id) REFERENCES organization_members(organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX idx_org_member_custom_roles_role ON organization_member_custom_roles (custom_role_id);
CREATE INDEX idx_org_member_custom_roles_user ON organization_member_custom_roles (user_id);

-- ================================================================================================
-- Organization credentials
-- API keys and machine apps an organization creates.
-- ================================================================================================

CREATE TABLE org_api_keys (
    id text NOT NULL,
    organization_id uuid NOT NULL,
    name text NOT NULL,
    secret_hash bytea NOT NULL,
    secret_hint text NOT NULL,
    scopes text[] NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    revoked_by uuid,
    CONSTRAINT org_api_keys_name_check CHECK ((char_length(name) >= 1) AND (char_length(name) <= 100)),
    CONSTRAINT org_api_keys_scopes_check CHECK ((cardinality(scopes) >= 1) AND (cardinality(scopes) <= 20)),
    CONSTRAINT org_api_keys_secret_hash_check CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT org_api_keys_pkey PRIMARY KEY (id),
    CONSTRAINT org_api_keys_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_org_api_keys_org ON org_api_keys (organization_id) WHERE (revoked_at IS NULL);

CREATE TABLE machine_apps (
    client_id text NOT NULL,
    organization_id uuid NOT NULL,
    name text NOT NULL,
    scopes text[] NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    disabled_at timestamptz,
    CONSTRAINT machine_apps_client_id_check CHECK (client_id ~ '^m2m_[0-9a-f]{32}$'),
    CONSTRAINT machine_apps_name_check CHECK ((char_length(name) >= 1) AND (char_length(name) <= 100)),
    CONSTRAINT machine_apps_scopes_check CHECK ((cardinality(scopes) >= 1) AND (cardinality(scopes) <= 20)),
    CONSTRAINT machine_apps_pkey PRIMARY KEY (client_id),
    CONSTRAINT machine_apps_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_machine_apps_org ON machine_apps (organization_id);

CREATE TABLE machine_app_credentials (
    id text NOT NULL,
    client_id text NOT NULL,
    secret_hash bytea NOT NULL,
    hint text NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    CONSTRAINT machine_app_credentials_secret_hash_check CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT machine_app_credentials_pkey PRIMARY KEY (id),
    CONSTRAINT machine_app_credentials_client_id_fkey FOREIGN KEY (client_id) REFERENCES machine_apps(client_id) ON DELETE CASCADE
);
CREATE INDEX idx_machine_app_credentials_live ON machine_app_credentials (client_id) WHERE (revoked_at IS NULL);

-- ================================================================================================
-- Enterprise SSO
-- SSO sign-in state, links, drafts, tests, key changes, SAML keys and setup links.
-- ================================================================================================

CREATE TABLE sso_login_states (
    id text NOT NULL,
    organization_id uuid NOT NULL,
    redirect_uri text,
    client_id text,
    pkce_verifier text,
    nonce text,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    request_id text,
    browser_token_hash text,
    flow_id text,
    reauth_session_id uuid,
    reauth_purpose text,
    test_target text,
    test_version bigint,
    test_actor_id uuid,
    test_setup_link_id uuid,
    CONSTRAINT sso_login_states_flow_id_check CHECK (char_length(flow_id) <= 64),
    CONSTRAINT sso_login_states_reauth_purpose_check CHECK (char_length(reauth_purpose) <= 64),
    CONSTRAINT sso_login_states_test_target_check CHECK (test_target IN ('draft', 'live')),
    CONSTRAINT sso_login_states_pkey PRIMARY KEY (id)
);

CREATE TABLE sso_links (
    organization_id uuid NOT NULL,
    idp_key text NOT NULL,
    subject text NOT NULL,
    name_id_format text,
    user_id uuid NOT NULL,
    linked_at timestamptz DEFAULT now() NOT NULL,
    linked_via text NOT NULL,
    CONSTRAINT sso_links_linked_via_check CHECK (linked_via IN ('proof', 'email_code', 'provisioned', 'directory', 'migrated', 'carried')),
    CONSTRAINT sso_links_pkey PRIMARY KEY (organization_id, idp_key, subject),
    CONSTRAINT sso_links_organization_id_idp_key_user_id_key UNIQUE (organization_id, idp_key, user_id),
    CONSTRAINT sso_links_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT sso_links_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_links_user ON sso_links (user_id);

CREATE TABLE sso_link_pending (
    id_hash text NOT NULL,
    browser_hash text NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    idp_key text NOT NULL,
    subject text NOT NULL,
    name_id_format text,
    amr text[] DEFAULT '{}'::text[] NOT NULL,
    initiated text NOT NULL,
    flow_id text,
    identity jsonb DEFAULT '{}' NOT NULL,
    otp_request_id uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT sso_link_pending_flow_id_check CHECK (char_length(flow_id) <= 64),
    CONSTRAINT sso_link_pending_initiated_check CHECK (initiated IN ('sp', 'idp')),
    CONSTRAINT sso_link_pending_pkey PRIMARY KEY (id_hash),
    CONSTRAINT sso_link_pending_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT sso_link_pending_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_link_pending_expires ON sso_link_pending (expires_at);
CREATE INDEX idx_sso_link_pending_org ON sso_link_pending (organization_id);
CREATE INDEX idx_sso_link_pending_user ON sso_link_pending (user_id);

CREATE TABLE sso_handoffs (
    handoff_hash text NOT NULL,
    browser_hash text NOT NULL,
    session_id uuid NOT NULL,
    initiated text NOT NULL,
    flow_id text,
    expires_at timestamptz NOT NULL,
    CONSTRAINT sso_handoffs_initiated_check CHECK (initiated IN ('sp', 'idp')),
    CONSTRAINT sso_handoffs_pkey PRIMARY KEY (handoff_hash),
    CONSTRAINT sso_handoffs_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_handoffs_session ON sso_handoffs (session_id);

CREATE TABLE sso_config_drafts (
    organization_id uuid NOT NULL,
    version bigint NOT NULL,
    base_version bigint NOT NULL,
    config jsonb NOT NULL,
    created_by uuid,
    updated_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    status text DEFAULT 'editing' NOT NULL,
    submitted_by uuid,
    submitted_at timestamptz,
    via_setup_link uuid,
    CONSTRAINT sso_config_drafts_status_check CHECK (status IN ('editing', 'submitted')),
    CONSTRAINT sso_config_drafts_pkey PRIMARY KEY (organization_id),
    CONSTRAINT sso_config_drafts_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE sso_test_results (
    id uuid NOT NULL,
    organization_id uuid NOT NULL,
    target text NOT NULL,
    version bigint NOT NULL,
    actor_id uuid,
    status text NOT NULL,
    reason text,
    idp_mfa boolean,
    result jsonb NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    setup_link_id uuid,
    CONSTRAINT sso_test_results_reason_check CHECK (char_length(reason) <= 64),
    CONSTRAINT sso_test_results_status_check CHECK (status IN ('verified', 'failed')),
    CONSTRAINT sso_test_results_target_check CHECK (target IN ('draft', 'live')),
    CONSTRAINT sso_test_results_pkey PRIMARY KEY (id),
    CONSTRAINT sso_test_results_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_test_results_link ON sso_test_results (setup_link_id, created_at DESC) WHERE (setup_link_id IS NOT NULL);
CREATE INDEX sso_test_results_org_created ON sso_test_results (organization_id, created_at DESC);

CREATE TABLE sso_key_changes (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    old_idp_key text NOT NULL,
    new_idp_key text NOT NULL,
    version bigint NOT NULL,
    approved_by uuid,
    approved_at timestamptz DEFAULT now() NOT NULL,
    carried_at timestamptz,
    carried_by uuid,
    carried jsonb,
    CONSTRAINT sso_key_changes_pkey PRIMARY KEY (id),
    CONSTRAINT sso_key_changes_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_key_changes_org ON sso_key_changes (organization_id, approved_at DESC);
CREATE UNIQUE INDEX uq_sso_key_changes_open ON sso_key_changes (organization_id) WHERE (carried_at IS NULL);

CREATE TABLE sso_cert_notices (
    organization_id uuid NOT NULL,
    cert_sha256 text NOT NULL,
    threshold_days integer NOT NULL,
    sent_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT sso_cert_notices_pkey PRIMARY KEY (organization_id, cert_sha256, threshold_days),
    CONSTRAINT sso_cert_notices_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE sso_idp_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    user_id uuid NOT NULL,
    name_id_hash text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    CONSTRAINT sso_idp_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT sso_idp_sessions_organization_id_user_id_name_id_hash_key UNIQUE (organization_id, user_id, name_id_hash),
    CONSTRAINT sso_idp_sessions_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT sso_idp_sessions_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_sso_idp_sessions_expiry ON sso_idp_sessions (expires_at);
CREATE INDEX idx_sso_idp_sessions_lookup ON sso_idp_sessions (organization_id, name_id_hash);

CREATE TABLE saml_sp_keys (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    status text NOT NULL,
    private_sealed text,
    certificate_pem text NOT NULL,
    cert_sha256 text NOT NULL,
    not_after timestamptz NOT NULL,
    created_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    activated_at timestamptz,
    retired_at timestamptz,
    wipe_after timestamptz,
    wiped_at timestamptz,
    CONSTRAINT saml_sp_keys_status_check CHECK (status IN ('active', 'next', 'retired', 'revoked')),
    CONSTRAINT saml_sp_keys_pkey PRIMARY KEY (id),
    CONSTRAINT saml_sp_keys_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_saml_sp_keys_org ON saml_sp_keys (organization_id);
CREATE INDEX idx_saml_sp_keys_wipe ON saml_sp_keys (wipe_after) WHERE (status = 'retired'::text);
CREATE UNIQUE INDEX uq_saml_sp_keys_active ON saml_sp_keys (organization_id) WHERE (status = 'active'::text);
CREATE UNIQUE INDEX uq_saml_sp_keys_next ON saml_sp_keys (organization_id) WHERE (status = 'next'::text);
CREATE UNIQUE INDEX uq_saml_sp_keys_retired ON saml_sp_keys (organization_id) WHERE (status = 'retired'::text);

CREATE TABLE saml_sp_key_epoch (
    id boolean DEFAULT true NOT NULL,
    epoch bigint DEFAULT 0 NOT NULL,
    CONSTRAINT saml_sp_key_epoch_id_check CHECK (id),
    CONSTRAINT saml_sp_key_epoch_pkey PRIMARY KEY (id)
);

CREATE TABLE setup_links (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    token_hash text NOT NULL,
    contact_email text,
    contact_scrubbed_at timestamptz,
    intents text[] NOT NULL,
    issued_by uuid NOT NULL,
    issued_by_power text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    revoked_by uuid,
    revoked_reason text,
    failed_codes integer DEFAULT 0 NOT NULL,
    lock_count integer DEFAULT 0 NOT NULL,
    domains_added integer DEFAULT 0 NOT NULL,
    locked_until timestamptz,
    last_verified_at timestamptz,
    completed_at timestamptz,
    CONSTRAINT setup_links_check CHECK ((expires_at >= (created_at + '1 day'::interval)) AND (expires_at <= (created_at + '30 days'::interval))),
    CONSTRAINT setup_links_check1 CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL)),
    CONSTRAINT setup_links_domains_added_check CHECK (domains_added >= 0),
    CONSTRAINT setup_links_intents_check CHECK ((cardinality(intents) BETWEEN 1 AND 4) AND (intents <@ ARRAY['domain', 'sso', 'scim', 'audit_stream'])),
    CONSTRAINT setup_links_issued_by_power_check CHECK (issued_by_power IN ('owner', 'platform_admin')),
    CONSTRAINT setup_links_revoked_reason_check CHECK (revoked_reason IN ('revoked', 'replaced', 'completed', 'expired')),
    CONSTRAINT setup_links_pkey PRIMARY KEY (id),
    CONSTRAINT setup_links_token_hash_key UNIQUE (token_hash),
    CONSTRAINT setup_links_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX uq_setup_links_active ON setup_links (organization_id) WHERE (revoked_at IS NULL);

CREATE TABLE setup_link_sessions (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    link_id uuid NOT NULL,
    secret_hash text NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    last_used_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    fresh_until timestamptz,
    CONSTRAINT setup_link_sessions_pkey PRIMARY KEY (id),
    CONSTRAINT setup_link_sessions_secret_hash_key UNIQUE (secret_hash),
    CONSTRAINT setup_link_sessions_link_id_fkey FOREIGN KEY (link_id) REFERENCES setup_links(id) ON DELETE CASCADE
);
CREATE INDEX idx_setup_link_sessions_link ON setup_link_sessions (link_id);

CREATE TABLE org_idp_group_roles (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    group_key text NOT NULL,
    role_id uuid NOT NULL,
    grants_admin boolean DEFAULT false NOT NULL,
    created_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT org_idp_group_roles_pkey PRIMARY KEY (id),
    CONSTRAINT org_idp_group_roles_organization_id_group_key_role_id_key UNIQUE (organization_id, group_key, role_id),
    CONSTRAINT org_idp_group_roles_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE,
    CONSTRAINT org_idp_group_roles_role_id_fkey FOREIGN KEY (role_id) REFERENCES roles(id)
);

-- ================================================================================================
-- SCIM directory sync
-- Directories, their tokens, provisioned users and groups, and the recompute queue.
-- ================================================================================================

CREATE TABLE scim_directories (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    organization_id uuid NOT NULL,
    state text DEFAULT 'observing' NOT NULL,
    resume_state text,
    seat_rule text DEFAULT 'mapped_groups' NOT NULL,
    dry_run_at timestamptz,
    dry_run_by uuid,
    authoritative_at timestamptz,
    authoritative_by uuid,
    created_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT scim_directories_check CHECK ((state = 'paused') = (resume_state IS NOT NULL)),
    CONSTRAINT scim_directories_resume_state_check CHECK (resume_state IN ('observing', 'authoritative')),
    CONSTRAINT scim_directories_seat_rule_check CHECK (seat_rule IN ('mapped_groups', 'all')),
    CONSTRAINT scim_directories_state_check CHECK (state IN ('observing', 'authoritative', 'paused')),
    CONSTRAINT scim_directories_pkey PRIMARY KEY (id),
    CONSTRAINT scim_directories_organization_id_key UNIQUE (organization_id),
    CONSTRAINT scim_directories_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);

CREATE TABLE scim_tokens (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    directory_id uuid NOT NULL,
    token_hash text NOT NULL,
    label text,
    created_by uuid,
    created_at timestamptz DEFAULT now() NOT NULL,
    last_used_at timestamptz,
    revoked_at timestamptz,
    via_setup_link uuid,
    CONSTRAINT scim_tokens_label_check CHECK ((label IS NULL) OR (char_length(label) <= 80)),
    CONSTRAINT scim_tokens_pkey PRIMARY KEY (id),
    CONSTRAINT scim_tokens_token_hash_key UNIQUE (token_hash),
    CONSTRAINT scim_tokens_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES scim_directories(id) ON DELETE CASCADE
);
CREATE INDEX idx_scim_tokens_directory ON scim_tokens (directory_id);
CREATE INDEX idx_scim_tokens_link ON scim_tokens (via_setup_link) WHERE (via_setup_link IS NOT NULL);

CREATE TABLE scim_users (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    directory_id uuid NOT NULL,
    user_id uuid,
    user_name text NOT NULL,
    external_id text,
    work_email text,
    active boolean NOT NULL,
    display_name text,
    link_state text NOT NULL,
    resource jsonb NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    deactivated_at timestamptz,
    deleted_at timestamptz,
    CONSTRAINT scim_users_link_state_check CHECK (link_state IN ('pending_create', 'created', 'linked', 'pending_link', 'unlinked', 'conflict')),
    CONSTRAINT scim_users_pkey PRIMARY KEY (id),
    CONSTRAINT scim_users_directory_id_id_key UNIQUE (directory_id, id),
    CONSTRAINT scim_users_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES scim_directories(id) ON DELETE CASCADE,
    CONSTRAINT scim_users_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX idx_scim_users_account ON scim_users (user_id) WHERE (user_id IS NOT NULL);
CREATE INDEX idx_scim_users_work_email ON scim_users (directory_id, work_email);
CREATE UNIQUE INDEX uq_scim_users_account ON scim_users (directory_id, user_id) WHERE ((user_id IS NOT NULL) AND (deleted_at IS NULL));
CREATE UNIQUE INDEX uq_scim_users_external ON scim_users (directory_id, external_id) WHERE ((external_id IS NOT NULL) AND (deleted_at IS NULL));
CREATE UNIQUE INDEX uq_scim_users_user_name ON scim_users (directory_id, lower(user_name)) WHERE (deleted_at IS NULL);

CREATE TABLE scim_groups (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    directory_id uuid NOT NULL,
    display_name text NOT NULL,
    external_id text,
    resource jsonb NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    deleted_at timestamptz,
    CONSTRAINT scim_groups_pkey PRIMARY KEY (id),
    CONSTRAINT scim_groups_directory_id_id_key UNIQUE (directory_id, id),
    CONSTRAINT scim_groups_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES scim_directories(id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX uq_scim_group_external ON scim_groups (directory_id, external_id) WHERE ((external_id IS NOT NULL) AND (deleted_at IS NULL));

CREATE TABLE scim_group_members (
    directory_id uuid NOT NULL,
    group_id uuid NOT NULL,
    scim_user_id uuid NOT NULL,
    CONSTRAINT scim_group_members_pkey PRIMARY KEY (group_id, scim_user_id),
    CONSTRAINT scim_group_members_directory_id_group_id_fkey FOREIGN KEY (directory_id, group_id) REFERENCES scim_groups(directory_id, id) ON DELETE CASCADE,
    CONSTRAINT scim_group_members_directory_id_scim_user_id_fkey FOREIGN KEY (directory_id, scim_user_id) REFERENCES scim_users(directory_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scim_group_members_user ON scim_group_members (scim_user_id);

CREATE TABLE scim_recompute_queue (
    id bigserial NOT NULL,
    directory_id uuid NOT NULL,
    scim_user_id uuid NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    next_attempt_at timestamptz DEFAULT now() NOT NULL,
    claimed_at timestamptz,
    last_error text,
    created_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT scim_recompute_queue_status_check CHECK (status IN ('pending', 'processing', 'done', 'failed')),
    CONSTRAINT scim_recompute_queue_pkey PRIMARY KEY (id),
    CONSTRAINT scim_recompute_queue_directory_id_scim_user_id_fkey FOREIGN KEY (directory_id, scim_user_id) REFERENCES scim_users(directory_id, id) ON DELETE CASCADE
);
CREATE INDEX idx_scim_recompute_directory ON scim_recompute_queue (directory_id, status);
CREATE INDEX idx_scim_recompute_due ON scim_recompute_queue (next_attempt_at) WHERE (status = ANY (ARRAY['pending'::text, 'processing'::text]));
CREATE UNIQUE INDEX uq_scim_recompute_pending ON scim_recompute_queue (scim_user_id) WHERE (status = 'pending'::text);

CREATE TABLE scim_request_errors (
    id bigserial NOT NULL,
    directory_id uuid NOT NULL,
    token_id uuid,
    at timestamptz DEFAULT now() NOT NULL,
    method text NOT NULL,
    route text NOT NULL,
    status integer NOT NULL,
    scim_type text,
    detail text,
    CONSTRAINT scim_request_errors_pkey PRIMARY KEY (id),
    CONSTRAINT scim_request_errors_directory_id_fkey FOREIGN KEY (directory_id) REFERENCES scim_directories(id) ON DELETE CASCADE
);
CREATE INDEX idx_scim_request_errors_at ON scim_request_errors (at);
CREATE INDEX idx_scim_request_errors_directory ON scim_request_errors (directory_id, at DESC);

-- ================================================================================================
-- Audit, webhooks and log streams
-- The hash-chained audit log and what is delivered from it.
-- ================================================================================================

CREATE TABLE audit_logs (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    user_id uuid NOT NULL,
    action text NOT NULL,
    ip_address text DEFAULT '' NOT NULL,
    user_agent text DEFAULT '' NOT NULL,
    details text,
    "timestamp" timestamptz DEFAULT now() NOT NULL,
    impersonator_id uuid,
    impersonation_session_id uuid,
    key text,
    actor jsonb,
    targets jsonb,
    context jsonb,
    organization_id uuid,
    result text,
    error text,
    metadata jsonb,
    prev_hash bytea,
    hash bytea,
    CONSTRAINT audit_logs_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_audit_actor_id ON audit_logs (((actor ->> 'id'::text)));
CREATE INDEX idx_audit_key ON audit_logs (key);
CREATE INDEX idx_audit_logs_impersonator ON audit_logs (impersonator_id) WHERE (impersonator_id IS NOT NULL);
CREATE INDEX idx_audit_org_ts ON audit_logs (organization_id, "timestamp" DESC) WHERE (organization_id IS NOT NULL);
CREATE INDEX idx_audit_targets ON audit_logs USING gin (targets);
CREATE INDEX idx_audit_ts ON audit_logs ("timestamp" DESC);
CREATE INDEX idx_audit_ts_id ON audit_logs ("timestamp", id);
CREATE INDEX idx_audit_user ON audit_logs (user_id);
CREATE UNIQUE INDEX uq_audit_logs_prev_hash ON audit_logs (prev_hash) WHERE (prev_hash IS NOT NULL);

CREATE TABLE audit_chain_head (
    id boolean DEFAULT true NOT NULL,
    last_hash bytea,
    last_timestamp timestamptz,
    last_id uuid,
    CONSTRAINT audit_chain_head_id_check CHECK (id),
    CONSTRAINT audit_chain_head_pkey PRIMARY KEY (id)
);

CREATE TABLE webhooks (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    url text NOT NULL,
    secret text NOT NULL,
    events jsonb DEFAULT '[]' NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    max_retries integer DEFAULT 3 NOT NULL,
    timeout_secs integer DEFAULT 30 NOT NULL,
    description text,
    created_at timestamptz DEFAULT now() NOT NULL,
    created_by uuid NOT NULL,
    include_pii boolean DEFAULT false NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    organization_id uuid,
    suspended_at timestamptz,
    suspended_by text,
    consecutive_failures integer DEFAULT 0 NOT NULL,
    CONSTRAINT webhooks_suspension_pair CHECK ((suspended_at IS NULL) = (suspended_by IS NULL)),
    CONSTRAINT webhooks_pkey PRIMARY KEY (id),
    CONSTRAINT webhooks_organization_id_fkey FOREIGN KEY (organization_id) REFERENCES organizations(id) ON DELETE CASCADE
);
CREATE INDEX idx_webhooks_organization ON webhooks (organization_id) WHERE (organization_id IS NOT NULL);

CREATE TABLE webhook_deliveries (
    id uuid DEFAULT uuid_generate_v4() NOT NULL,
    webhook_id uuid NOT NULL,
    event_type text NOT NULL,
    payload jsonb NOT NULL,
    status text DEFAULT 'pending' NOT NULL,
    status_code integer,
    response_body text,
    attempts integer DEFAULT 0 NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    delivered_at timestamptz,
    next_attempt_at timestamptz,
    last_attempt_at timestamptz,
    last_error text,
    audit_id uuid,
    replay_of uuid,
    leased_until timestamptz,
    CONSTRAINT webhook_deliveries_status_check CHECK (status IN ('pending', 'delivered', 'failed')),
    CONSTRAINT webhook_deliveries_pkey PRIMARY KEY (id),
    CONSTRAINT webhook_deliveries_webhook_id_fkey FOREIGN KEY (webhook_id) REFERENCES webhooks(id) ON DELETE CASCADE
);
CREATE INDEX idx_webhook_deliveries_created ON webhook_deliveries (created_at DESC);
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries (next_attempt_at) WHERE (status = 'pending'::text);
CREATE INDEX idx_webhook_deliveries_hook_page ON webhook_deliveries (webhook_id, created_at DESC, id DESC);
CREATE INDEX idx_webhook_deliveries_webhook ON webhook_deliveries (webhook_id);

CREATE TABLE log_streams (
    id uuid DEFAULT gen_random_uuid() NOT NULL,
    kind text NOT NULL,
    name text NOT NULL,
    endpoint text NOT NULL,
    secret text NOT NULL,
    settings jsonb DEFAULT '{}' NOT NULL,
    key_prefixes text[] DEFAULT '{}'::text[] NOT NULL,
    status text DEFAULT 'active' NOT NULL,
    cursor_timestamp timestamptz NOT NULL,
    cursor_id uuid NOT NULL,
    lease_until timestamptz,
    next_attempt_at timestamptz DEFAULT now() NOT NULL,
    consecutive_failures integer DEFAULT 0 NOT NULL,
    last_success_at timestamptz,
    last_error text,
    created_by uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    lease_token uuid,
    CONSTRAINT log_streams_kind_check CHECK (kind IN ('datadog', 'splunk_hec', 'https')),
    CONSTRAINT log_streams_last_error_check CHECK (char_length(last_error) <= 500),
    CONSTRAINT log_streams_name_check CHECK ((char_length(name) >= 1) AND (char_length(name) <= 100)),
    CONSTRAINT log_streams_status_check CHECK (status IN ('active', 'failing', 'disabled')),
    CONSTRAINT log_streams_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_log_streams_due ON log_streams (next_attempt_at) WHERE (status <> 'disabled'::text);

CREATE TABLE incidents (
    id uuid NOT NULL,
    severity text NOT NULL,
    title text NOT NULL,
    detected_at timestamptz NOT NULL,
    contained_at timestamptz,
    resolved_at timestamptz,
    reported_authority_at timestamptz,
    reported_regulator_at timestamptz,
    users_notified_at timestamptz,
    summary text DEFAULT '' NOT NULL,
    affected_user_count integer,
    evidence_audit_export_id uuid,
    created_by uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    updated_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT incidents_affected_user_count_check CHECK ((affected_user_count IS NULL) OR (affected_user_count >= 0)),
    CONSTRAINT incidents_regulator_after_detected CHECK ((reported_regulator_at IS NULL) OR (reported_regulator_at >= detected_at)),
    CONSTRAINT incidents_authority_after_detected CHECK ((reported_authority_at IS NULL) OR (reported_authority_at >= detected_at)),
    CONSTRAINT incidents_contained_after_detected CHECK ((contained_at IS NULL) OR (contained_at >= detected_at)),
    CONSTRAINT incidents_users_after_detected CHECK ((users_notified_at IS NULL) OR (users_notified_at >= detected_at)),
    CONSTRAINT incidents_resolved_after_detected CHECK ((resolved_at IS NULL) OR (resolved_at >= detected_at)),
    CONSTRAINT incidents_severity_check CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    CONSTRAINT incidents_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_incidents_detected ON incidents (detected_at DESC, id);
CREATE INDEX idx_incidents_open ON incidents (detected_at DESC) WHERE (resolved_at IS NULL);

-- ================================================================================================
-- Privacy
-- Consent notices and records, rights requests, retention, erasure and account deletion.
-- ================================================================================================

CREATE TABLE consent_notices (
    id uuid NOT NULL,
    purpose text NOT NULL,
    version integer NOT NULL,
    language text NOT NULL,
    title text,
    body_url text NOT NULL,
    body_hash bytea NOT NULL,
    published_at timestamptz NOT NULL,
    retired_at timestamptz,
    CONSTRAINT consent_notices_pkey PRIMARY KEY (id),
    CONSTRAINT consent_notices_purpose_version_language_key UNIQUE (purpose, version, language)
);

CREATE TABLE consents (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    purpose text NOT NULL,
    notice_id uuid,
    granted_at timestamptz NOT NULL,
    withdrawn_at timestamptz,
    channel text NOT NULL,
    evidence jsonb DEFAULT '{}' NOT NULL,
    guardian_user_id uuid,
    CONSTRAINT consents_channel_check CHECK (channel IN ('web', 'mobile', 'admin', 'import')),
    CONSTRAINT consents_pkey PRIMARY KEY (id),
    CONSTRAINT consents_notice_id_fkey FOREIGN KEY (notice_id) REFERENCES consent_notices(id)
);
CREATE INDEX idx_consents_user_purpose_granted ON consents (user_id, purpose, granted_at DESC);

CREATE TABLE user_consents (
    user_id uuid NOT NULL,
    client_id text NOT NULL,
    scopes jsonb DEFAULT '[]' NOT NULL,
    granted_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT user_consents_pkey PRIMARY KEY (user_id, client_id)
);

CREATE TABLE rights_requests (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    kind text NOT NULL,
    status text NOT NULL,
    received_at timestamptz NOT NULL,
    due_at timestamptz NOT NULL,
    fulfilled_at timestamptz,
    details jsonb DEFAULT '{}' NOT NULL,
    export_audit_id uuid,
    handled_by uuid,
    response text,
    CONSTRAINT rights_requests_kind_check CHECK (kind IN ('access', 'correction', 'erasure', 'grievance', 'nomination')),
    CONSTRAINT rights_requests_status_check CHECK (status IN ('received', 'in_progress', 'fulfilled', 'rejected')),
    CONSTRAINT rights_requests_pkey PRIMARY KEY (id)
);
CREATE INDEX idx_rights_requests_status_due ON rights_requests (status, due_at);
CREATE INDEX idx_rights_requests_user_received ON rights_requests (user_id, received_at DESC);

CREATE TABLE retention_policies (
    data_class text NOT NULL,
    retain_days integer NOT NULL,
    legal_basis text NOT NULL,
    notes text,
    updated_at timestamptz DEFAULT now() NOT NULL,
    updated_by uuid,
    CONSTRAINT retention_logs_min_one_year CHECK ((data_class NOT IN ('audit_log', 'login_history')) OR (retain_days = 0) OR (retain_days >= 365)),
    CONSTRAINT retention_policies_retain_days_check CHECK ((retain_days >= 0) AND (retain_days <= 36500)),
    CONSTRAINT retention_policies_pkey PRIMARY KEY (data_class)
);

CREATE TABLE erasure_jobs (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    scheduled_for timestamptz NOT NULL,
    notified_at timestamptz,
    cancelled_at timestamptz,
    cancelled_reason text,
    executed_at timestamptz,
    proof jsonb,
    reason text DEFAULT 'inactivity' NOT NULL,
    idempotency_key text,
    CONSTRAINT erasure_jobs_reason_known CHECK (reason IN ('inactivity', 'user_request', 'admin')),
    CONSTRAINT erasure_jobs_pkey PRIMARY KEY (id),
    CONSTRAINT erasure_jobs_idempotency_key_key UNIQUE (idempotency_key)
);
CREATE INDEX idx_erasure_jobs_due ON erasure_jobs (scheduled_for) WHERE ((executed_at IS NULL) AND (cancelled_at IS NULL));
CREATE INDEX idx_erasure_jobs_user ON erasure_jobs (user_id, created_at DESC);
CREATE UNIQUE INDEX idx_erasure_jobs_one_open_per_user ON erasure_jobs (user_id) WHERE ((executed_at IS NULL) AND (cancelled_at IS NULL));

CREATE TABLE maintenance_runs (
    name text NOT NULL,
    ran_at timestamptz DEFAULT now() NOT NULL,
    result jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT maintenance_runs_pkey PRIMARY KEY (name)
);

CREATE TABLE account_deletion_otp_challenges (
    id uuid NOT NULL,
    user_id uuid NOT NULL,
    session_id uuid NOT NULL,
    scope text NOT NULL,
    action text NOT NULL,
    phone_e164 text,
    phone_hash text NOT NULL,
    idempotency_key_hash text NOT NULL,
    provider_request_id text,
    delivery_state text NOT NULL,
    attempt_count smallint DEFAULT 0 NOT NULL,
    created_at timestamptz DEFAULT now() NOT NULL,
    expires_at timestamptz NOT NULL,
    verified_at timestamptz,
    proof_hash text,
    proof_expires_at timestamptz,
    proof_used_at timestamptz,
    channel text DEFAULT 'sms' NOT NULL,
    email text,
    code_hash text,
    CONSTRAINT account_deletion_otp_challenges_action_check CHECK (action = 'request'),
    CONSTRAINT account_deletion_otp_challenges_attempt_count_check CHECK ((attempt_count >= 0) AND (attempt_count <= 5)),
    CONSTRAINT account_deletion_otp_challenges_channel_check CHECK (channel IN ('sms', 'email', 'password')),
    CONSTRAINT account_deletion_otp_challenges_check CHECK ((proof_hash IS NULL) = (proof_expires_at IS NULL)),
    CONSTRAINT account_deletion_otp_challenges_delivery_state_check CHECK (delivery_state IN ('sending', 'sent', 'failed')),
    CONSTRAINT account_deletion_otp_challenges_scope_check CHECK (scope = 'account'),
    CONSTRAINT account_deletion_otp_destination CHECK (((channel = 'sms') AND (phone_e164 IS NOT NULL) AND (email IS NULL) AND (code_hash IS NULL)) OR ((channel = 'email') AND (email IS NOT NULL) AND (phone_e164 IS NULL) AND (code_hash IS NOT NULL)) OR ((channel = 'password') AND (phone_e164 IS NULL) AND (email IS NULL) AND (code_hash IS NULL))),
    CONSTRAINT account_deletion_otp_challenges_pkey PRIMARY KEY (id),
    CONSTRAINT account_deletion_otp_challenge_user_id_idempotency_key_hash_key UNIQUE (user_id, idempotency_key_hash),
    CONSTRAINT account_deletion_otp_challenges_proof_hash_key UNIQUE (proof_hash),
    CONSTRAINT account_deletion_otp_challenges_provider_request_id_key UNIQUE (provider_request_id),
    CONSTRAINT account_deletion_otp_challenges_session_id_fkey FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE,
    CONSTRAINT account_deletion_otp_challenges_user_id_fkey FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE INDEX idx_account_deletion_otp_phone_window ON account_deletion_otp_challenges (phone_hash, created_at DESC);
CREATE INDEX idx_account_deletion_otp_subject ON account_deletion_otp_challenges (user_id, session_id, scope, action, created_at DESC);
COMMENT ON COLUMN account_deletion_otp_challenges.phone_hash IS 'Hash of the destination (phone or email); drives the per-destination rate limit';

-- ================================================================================================
-- Authorization mirror
-- The optional OpenFGA mirror's switch, outbox and reconcile runs.
-- ================================================================================================

CREATE TABLE authz_mirror (
    singleton boolean DEFAULT true NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    changed_at timestamptz DEFAULT now() NOT NULL,
    CONSTRAINT authz_mirror_singleton_check CHECK (singleton),
    CONSTRAINT authz_mirror_pkey PRIMARY KEY (singleton)
);

CREATE TABLE authz_outbox (
    id bigserial NOT NULL,
    kind text NOT NULL,
    organization_id uuid,
    user_id uuid,
    status text DEFAULT 'pending' NOT NULL,
    attempts integer DEFAULT 0 NOT NULL,
    last_error text,
    next_attempt_at timestamptz DEFAULT now() NOT NULL,
    last_attempt_at timestamptz,
    created_at timestamptz DEFAULT now() NOT NULL,
    applied_at timestamptz,
    CONSTRAINT authz_outbox_key_check CHECK (((kind = 'membership') AND (organization_id IS NOT NULL) AND (user_id IS NOT NULL)) OR ((kind = 'organization') AND (organization_id IS NOT NULL) AND (user_id IS NULL)) OR ((kind = 'global_roles') AND (organization_id IS NULL) AND (user_id IS NOT NULL))),
    CONSTRAINT authz_outbox_kind_check CHECK (kind IN ('membership', 'organization', 'global_roles')),
    CONSTRAINT authz_outbox_status_check CHECK (status IN ('pending', 'processing', 'applied', 'failed')),
    CONSTRAINT authz_outbox_pkey PRIMARY KEY (id)
);
CREATE INDEX authz_outbox_due ON authz_outbox (next_attempt_at) WHERE (status = ANY (ARRAY['pending'::text, 'processing'::text]));
CREATE UNIQUE INDEX authz_outbox_one_pending ON authz_outbox (kind, COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid), COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE (status = 'pending'::text);

CREATE TABLE authz_reconcile_runs (
    id bigserial NOT NULL,
    trigger text NOT NULL,
    started_at timestamptz NOT NULL,
    finished_at timestamptz DEFAULT now() NOT NULL,
    keys_checked bigint DEFAULT 0 NOT NULL,
    keys_drifted bigint DEFAULT 0 NOT NULL,
    error text,
    mode text DEFAULT 'apply' NOT NULL,
    tuples_to_write bigint DEFAULT 0 NOT NULL,
    tuples_to_delete bigint DEFAULT 0 NOT NULL,
    by_relation jsonb DEFAULT '{}' NOT NULL,
    CONSTRAINT authz_reconcile_runs_mode_check CHECK (mode IN ('apply', 'report', 'dry_run')),
    CONSTRAINT authz_reconcile_runs_trigger_check CHECK (trigger IN ('scheduled', 'admin')),
    CONSTRAINT authz_reconcile_runs_pkey PRIMARY KEY (id)
);
CREATE INDEX authz_reconcile_runs_finished ON authz_reconcile_runs (finished_at DESC);

CREATE TABLE authz_reconcile_drift (
    id bigserial NOT NULL,
    run_id bigint NOT NULL,
    key_kind text NOT NULL,
    organization_id uuid,
    user_id uuid,
    action text NOT NULL,
    relation text NOT NULL,
    object text NOT NULL,
    tuple_user text NOT NULL,
    CONSTRAINT authz_reconcile_drift_action_check CHECK (action IN ('write', 'delete')),
    CONSTRAINT authz_reconcile_drift_key_kind_check CHECK (key_kind IN ('membership', 'organization', 'global_roles')),
    CONSTRAINT authz_reconcile_drift_pkey PRIMARY KEY (id),
    CONSTRAINT authz_reconcile_drift_run_id_fkey FOREIGN KEY (run_id) REFERENCES authz_reconcile_runs(id) ON DELETE CASCADE
);
CREATE INDEX authz_reconcile_drift_run ON authz_reconcile_drift (run_id, id);

-- ================================================================================================
-- Triggers
-- The audit log is append-only, the authorization mirror and SCIM queue follow membership
-- changes, and deleting a person ends their impersonation sessions.
-- ================================================================================================

CREATE FUNCTION audit_logs_append_only() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF COALESCE(current_setting('lullaby.audit_maintenance', true), '') = 'on' THEN
        -- Maintenance mode.
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        -- Retention: the floor is 365 days; 364 leaves a day of clock-skew margin.
        IF OLD."timestamp" < now() - interval '364 days' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_logs rows cannot be deleted before they are 365 days old'
            USING ERRCODE = 'check_violation';
    END IF;
    -- UPDATE: only `details`, only on a row from before the chain.
    IF OLD.hash IS NULL AND (to_jsonb(NEW) - 'details') = (to_jsonb(OLD) - 'details') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_logs rows cannot be updated'
        USING ERRCODE = 'check_violation';
END
$$;

CREATE FUNCTION authz_global_role_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_platform(OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        PERFORM authz_mark_platform(NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION authz_mark_org(org uuid) RETURNS void
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, organization_id)
        VALUES ('organization', org)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
END;
$$;

CREATE FUNCTION authz_mark_platform(usr uuid) RETURNS void
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, user_id)
        VALUES ('global_roles', usr)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$;

CREATE FUNCTION authz_mark_seat(org uuid, usr uuid) RETURNS void
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, organization_id, user_id)
        VALUES ('membership', org, usr)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$;

CREATE FUNCTION authz_member_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    -- Only what decides the seat: an SSO sign-in rewrites last_sso_login on every sign-in and
    -- must not churn tokens or the queue.
    IF TG_OP = 'UPDATE'
        AND NEW.organization_id = OLD.organization_id
        AND NEW.user_id = OLD.user_id
        AND NEW.role IS NOT DISTINCT FROM OLD.role
        AND NEW.roles IS NOT DISTINCT FROM OLD.roles
        AND NEW.status IS NOT DISTINCT FROM OLD.status
    THEN
        RETURN NULL;
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_seat(OLD.organization_id, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE')
        AND (TG_OP = 'INSERT' OR NEW.organization_id <> OLD.organization_id OR NEW.user_id <> OLD.user_id)
    THEN
        PERFORM authz_mark_seat(NEW.organization_id, NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION authz_member_role_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_seat(OLD.organization_id, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        PERFORM authz_mark_seat(NEW.organization_id, NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION authz_org_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
DECLARE
    m RECORD;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM authz_mark_org(OLD.id);
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT'
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.parent_id IS DISTINCT FROM OLD.parent_id
        OR NEW.status IS DISTINCT FROM OLD.status
    THEN
        PERFORM authz_mark_org(NEW.id);
    END IF;
    IF TG_OP = 'UPDATE'
        AND (NEW.status IS DISTINCT FROM OLD.status OR NEW.kind IS DISTINCT FROM OLD.kind)
    THEN
        FOR m IN SELECT user_id FROM organization_members WHERE organization_id = NEW.id LOOP
            PERFORM authz_mark_seat(NEW.id, m.user_id);
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION end_impersonations_on_user_delete() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    UPDATE impersonation_sessions
       SET ended_at = NOW(), end_reason = 'account_deleted'
     WHERE ended_at IS NULL
       AND (impersonator_id = OLD.id OR target_user_id = OLD.id);
    RETURN OLD;
END;
$$;

CREATE FUNCTION scim_enqueue_account(p_org uuid, p_user uuid) RETURNS bigint
    LANGUAGE plpgsql
    AS $$
DECLARE
    added BIGINT;
BEGIN
    WITH picked AS (
        SELECT DISTINCT ON (su.directory_id) su.directory_id, su.id
          FROM scim_users su JOIN scim_directories d ON d.id = su.directory_id
         WHERE d.organization_id = p_org AND su.user_id = p_user
           AND (d.state = 'authoritative' OR (d.state = 'paused' AND d.resume_state = 'authoritative'))
         ORDER BY su.directory_id, (su.deleted_at IS NULL) DESC, su.updated_at DESC, su.id),
    locked AS (
        SELECT s.directory_id, s.id FROM scim_users s
         WHERE (s.directory_id, s.id) IN (SELECT directory_id, id FROM picked)
           FOR NO KEY UPDATE SKIP LOCKED),
    queued AS (
        INSERT INTO scim_recompute_queue (directory_id, scim_user_id)
        SELECT directory_id, id FROM locked
        ON CONFLICT (scim_user_id) WHERE status = 'pending' DO NOTHING
        RETURNING 1)
    SELECT COUNT(*) INTO added FROM queued;
    RETURN added;
END;
$$;

CREATE FUNCTION scim_owner_id_changed() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF OLD.owner_id IS NOT NULL THEN
        PERFORM scim_enqueue_account(OLD.id, OLD.owner_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE FUNCTION scim_owner_role_dropped() RETURNS trigger
    LANGUAGE plpgsql
    AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM roles r WHERE r.id = OLD.role_id AND r.name = 'owner') THEN
        PERFORM scim_enqueue_account(OLD.organization_id, OLD.user_id);
    END IF;
    RETURN NULL;
END;
$$;

CREATE TRIGGER audit_logs_append_only BEFORE DELETE OR UPDATE ON audit_logs FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
CREATE TRIGGER authz_dirty_member_custom_role AFTER INSERT OR DELETE ON organization_member_custom_roles FOR EACH ROW EXECUTE FUNCTION authz_member_role_changed();
CREATE TRIGGER authz_dirty_member_role AFTER INSERT OR DELETE OR UPDATE ON organization_member_roles FOR EACH ROW EXECUTE FUNCTION authz_member_role_changed();
CREATE TRIGGER scim_owner_role_dropped AFTER DELETE ON organization_member_roles FOR EACH ROW EXECUTE FUNCTION scim_owner_role_dropped();
CREATE TRIGGER authz_dirty_member AFTER INSERT OR DELETE OR UPDATE ON organization_members FOR EACH ROW EXECUTE FUNCTION authz_member_changed();
CREATE TRIGGER authz_dirty_org AFTER INSERT OR DELETE OR UPDATE ON organizations FOR EACH ROW EXECUTE FUNCTION authz_org_changed();
CREATE TRIGGER scim_owner_id_changed AFTER UPDATE OF owner_id ON organizations FOR EACH ROW WHEN ((old.owner_id IS DISTINCT FROM new.owner_id)) EXECUTE FUNCTION scim_owner_id_changed();
CREATE TRIGGER authz_dirty_global_role AFTER INSERT OR DELETE OR UPDATE ON user_global_roles FOR EACH ROW EXECUTE FUNCTION authz_global_role_changed();
CREATE TRIGGER end_impersonations_on_user_delete BEFORE DELETE ON users FOR EACH ROW EXECUTE FUNCTION end_impersonations_on_user_delete();

-- ================================================================================================
-- Seed data
-- The rows the service needs before anyone signs in. Operators change roles, scopes, retention
-- and the sign-in experience from the console afterwards.
-- ================================================================================================

-- Single-row state that writers lock or bump.
INSERT INTO audit_chain_head (id) VALUES (TRUE);
INSERT INTO signing_key_epoch (id) VALUES (TRUE);
INSERT INTO saml_sp_key_epoch (id) VALUES (TRUE);
-- The authorization mirror queues changes from the start; the OpenFGA worker drains the queue
-- only when the `openfga` feature and `[openfga]` config are on.
INSERT INTO authz_mirror (singleton, enabled) VALUES (TRUE, TRUE);

-- Hosted sign-in: phone or email, each with a code or a password; Google and Apple; TOTP,
-- passkeys and backup codes offered at sign-in.
INSERT INTO sign_in_experience (id, sign_in, sign_up, social, mfa, passkey_sign_in, password_policy, captcha)
VALUES (
    1,
    '[{"identifier":"phone","verification_code":true,"password":true,"is_password_primary":false},
      {"identifier":"email","verification_code":true,"password":true,"is_password_primary":false}]',
    '{"identifiers":["phone","email"],"password":false,"verify":true}',
    '["google","apple"]',
    '{"factors":["totp","webauthn","backup_code"],"policy":"prompt_only_at_sign_in"}',
    TRUE,
    '{"min_length":8,"max_length":128,"require_uppercase":true,"require_lowercase":true,"require_digit":true,"require_special":false,"password_history_count":5,"max_age_days":0,"expiry_warning_days":14}',
    '{"provider":"none"}'
);

-- The one global role.
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('admin', 'Admin', 'Platform administrator', NULL, FALSE, TRUE);

-- The organization role template (owner, admin, member) and the scopes its roles grant.
INSERT INTO organization_scopes (name, description) VALUES
    ('org:members:read', 'See the organization''s members and their roles'),
    ('org:members:write', 'Invite members, change member roles, remove members'),
    ('org:settings:write', 'Change organization settings, create child organizations, set auto-join'),
    ('org:billing:write', 'Manage billing and payment details'),
    ('org:credentials:write', 'Create and revoke API keys and machine apps');

INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('owner', 'Owner', 'Full control of the organization, billing included', 'organization', FALSE, TRUE),
    ('admin', 'Admin', 'Manage members, settings and credentials; no billing', 'organization', FALSE, TRUE),
    ('member', 'Member', 'See the organization''s members', 'organization', TRUE, TRUE);

INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
  FROM (VALUES
        ('owner', 'org:members:read'), ('owner', 'org:members:write'), ('owner', 'org:settings:write'),
        ('owner', 'org:billing:write'), ('owner', 'org:credentials:write'),
        ('admin', 'org:members:read'), ('admin', 'org:members:write'), ('admin', 'org:settings:write'),
        ('admin', 'org:credentials:write'),
        ('member', 'org:members:read')
       ) AS g (role_name, scope_name)
  JOIN roles r ON r.name = g.role_name AND r.org_type = 'organization'
  JOIN organization_scopes s ON s.name = g.scope_name;

-- Scopes an organization's API keys and machine apps may hold.
INSERT INTO developer_scopes (name, description) VALUES
    ('events:read', 'Read the organization''s event feed'),
    ('org:members:read', 'Read the organization''s members');

-- Consent notices a person accepts; the body hash is of the notice URL until an operator
-- publishes a real text.
INSERT INTO consent_notices (id, purpose, version, language, title, body_url, body_hash, published_at)
SELECT gen_random_uuid(), n.purpose, 1, 'en', n.title, '/legal/' || n.purpose,
       sha256(convert_to('/legal/' || n.purpose, 'UTF8')), NOW()
  FROM (VALUES ('account', 'Your account'), ('marketing', 'Updates and offers')) AS n (purpose, title);

-- How long each class of data is kept (days; 0 keeps it forever). These are defaults, not legal
-- advice: an operator sets each period for the law that applies to them (console "Retention" or
-- PUT /admin/retention/:class). Audit and sign-in logs cannot be set to 1-364 days.
INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('login_history', 365,
     'Security evidence: sign-in records help investigate account takeover; kept at least a year, a common security-logging baseline',
     'Cannot be set to 1-364 days.'),
    ('audit_log', 365,
     'Security evidence and accountability: who changed what; kept at least a year, a common security-logging baseline',
     'Cannot be set to 1-364 days.'),
    ('expired_sessions', 30,
     'Security operations: recent sessions help investigate account takeover',
     'Days after a session or token expires.'),
    ('temp_data', 1,
     'Operational: short-lived ceremony state (passkey and MFA challenges); purpose served at expiry',
     NULL),
    ('webhook_deliveries', 30,
     'Operational: delivery debugging and replay window; payloads are derived from the audit log',
     NULL),
    ('one_time_tokens', 1,
     'Operational: magic-link tokens; kept a day past expiry for abuse review, then purpose served',
     'Days after the token expired.'),
    ('inactive_accounts', 0,
     'Storage limitation: erase accounts nobody has used for this long. Off by default; set a period if the law or your policy asks for it',
     'Days since the last sign-in. 0 never erases. A 48-hour notice goes out before erasure.'),
    ('deleted_account_tombstone', 365,
     'Keeps an erased account from being resurrected by a stale token or a restored backup; holds no personal data',
     'Days after the erasure job executed. 0 keeps tombstones forever.'),
    ('merge_snapshots', 90,
     'Storage limitation: the snapshot holds a whole user row; purpose served once the merge can no longer be rolled back',
     'Days after the merge. Also nulled when the donor or the survivor is erased. The merge row is kept.'),
    ('invitations', 90,
     'Storage limitation: the invitee email or phone belongs to a person who may never have had an account; purpose served once the invitation is closed',
     'Days after an invitation was accepted, expired or revoked. Pending invitations that can still be accepted are never deleted.'),
    ('recovery_attempts', 365,
     'Security evidence: verification data, IP and user agent of a recovery request; kept a year, then purpose served',
     'Days after a closed attempt was resolved (or created, if it never was). Pending attempts are never deleted.'),
    ('known_ips', 365,
     'Storage limitation: an IP address tied to an account; purpose (spotting new sign-in places) served once the address is a year stale',
     'Days since the address was last seen. A forgotten address counts as new at the next sign-in.'),
    ('setup_links', 30,
     'Storage limitation: the address of an IT contact who has no account, given to carry out the customer''s setup request; purpose served once the link is over',
     'Days after the link was revoked, completed or expired. The row stays; only the address is removed.'),
    ('scim_deleted_resources', 30,
     'Storage limitation: a person the organization''s identity provider removed from its directory; the tombstone answers a retried delete and is no longer needed after this period',
     'Days after the directory user or group was deleted. Nothing is deleted before the identity provider asks.'),
    ('scim_request_errors', 30,
     'Storage limitation: a short troubleshooting record of failed directory requests (method, route, status and kind only, no attribute value, address or token), needed to help the owner fix an identity provider mapping',
     'Days after the failed request.');
