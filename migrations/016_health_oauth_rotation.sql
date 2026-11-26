-- Treato Health OAuth authorization-code, OTP, refresh rotation, and step-up state.

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS require_pkce BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS rotate_refresh_tokens BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS access_token_ttl_secs INTEGER,
    ADD COLUMN IF NOT EXISTS refresh_inactivity_ttl_secs INTEGER,
    ADD COLUMN IF NOT EXISTS refresh_absolute_ttl_secs INTEGER;

ALTER TABLE authorization_codes
    ADD COLUMN IF NOT EXISTS authentication_method TEXT,
    ADD COLUMN IF NOT EXISTS assurance_level TEXT,
    ADD COLUMN IF NOT EXISTS security_transaction_id TEXT,
    ADD COLUMN IF NOT EXISTS exchange_idempotency_key TEXT,
    ADD COLUMN IF NOT EXISTS exchange_request_hash TEXT,
    ADD COLUMN IF NOT EXISTS exchange_response JSONB,
    ADD COLUMN IF NOT EXISTS exchange_recovery_expires_at TIMESTAMPTZ;

CREATE TABLE health_otp_challenges (
    id TEXT PRIMARY KEY,
    client_id TEXT NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
    channel TEXT NOT NULL CHECK (channel IN ('sms', 'email')),
    destination TEXT NOT NULL,
    destination_hint TEXT NOT NULL,
    provider_request_id TEXT,
    purpose TEXT NOT NULL CHECK (purpose = 'sign_in'),
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    code_challenge_method TEXT NOT NULL CHECK (code_challenge_method = 'S256'),
    oauth_state TEXT NOT NULL,
    installation_hash TEXT NOT NULL,
    create_idempotency_key TEXT NOT NULL,
    resend_idempotency_key TEXT,
    verify_idempotency_key TEXT,
    authorization_code TEXT,
    replaced_by TEXT REFERENCES health_otp_challenges(id),
    possession_verified_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    resend_at TIMESTAMPTZ NOT NULL,
    UNIQUE (client_id, create_idempotency_key),
    UNIQUE (resend_idempotency_key),
    UNIQUE (verify_idempotency_key)
);
CREATE INDEX idx_health_otp_expires ON health_otp_challenges (expires_at);

CREATE TABLE health_session_metadata (
    session_id UUID PRIMARY KEY REFERENCES sessions(id) ON DELETE CASCADE,
    family_id UUID NOT NULL UNIQUE,
    assurance_level TEXT NOT NULL CHECK (assurance_level IN ('baseline', 'strong')),
    authentication_methods JSONB NOT NULL DEFAULT '[]',
    authenticated_at TIMESTAMPTZ NOT NULL,
    strong_until TIMESTAMPTZ,
    absolute_expires_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE health_refresh_tokens (
    token_hash TEXT PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    family_id UUID NOT NULL,
    client_id TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    scopes JSONB NOT NULL DEFAULT '[]',
    issued_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    inactivity_expires_at TIMESTAMPTZ NOT NULL,
    absolute_expires_at TIMESTAMPTZ NOT NULL,
    spent_at TIMESTAMPTZ,
    refresh_attempt_id TEXT,
    successor_response JSONB,
    recovery_expires_at TIMESTAMPTZ
);
CREATE INDEX idx_health_refresh_family ON health_refresh_tokens (family_id);
CREATE INDEX idx_health_refresh_session ON health_refresh_tokens (session_id);

CREATE TABLE health_security_transactions (
    id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('passkey_enrollment', 'step_up')),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    purpose TEXT,
    redirect_uri TEXT NOT NULL,
    code_challenge TEXT NOT NULL,
    oauth_state TEXT NOT NULL,
    start_idempotency_key TEXT NOT NULL UNIQUE,
    webauthn_state JSONB,
    completion_code_hash TEXT,
    completion_idempotency_key TEXT,
    completion_response JSONB,
    completed_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_health_security_lookup
    ON health_security_transactions (kind, user_id, oauth_state, code_challenge)
    WHERE completed_at IS NULL;

CREATE TABLE health_step_up_proofs (
    token_hash TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);

CREATE TABLE health_idempotency (
    idempotency_key TEXT PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    operation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);
