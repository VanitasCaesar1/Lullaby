-- Migration 010: Account Integrity (Section 18)
-- Multi-credential model, credential audit, account merging, recovery infrastructure

-- ============================================================
-- 1. user_credentials — one identity, many credentials
-- ============================================================
CREATE TABLE user_credentials (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

    -- Credential type
    credential_type TEXT NOT NULL,

    -- The identifier (phone number, email address, passkey ID, SSO subject)
    identifier TEXT NOT NULL,

    -- Normalized identifier for dedup (lowercase email, E.164 phone)
    identifier_normalized TEXT NOT NULL,

    -- Verification status
    is_verified BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at TIMESTAMPTZ,

    -- Is this the primary credential for this type?
    is_primary BOOLEAN NOT NULL DEFAULT FALSE,

    -- Credential-specific metadata (JSON)
    metadata JSONB NOT NULL DEFAULT '{}',

    -- Lifecycle
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    detached_at TIMESTAMPTZ,

    CONSTRAINT valid_credential_type CHECK (
        credential_type IN ('phone', 'email', 'passkey', 'sso', 'password')
    )
);

-- Only ONE verified credential per (type, identifier) globally
CREATE UNIQUE INDEX idx_credentials_unique_active
    ON user_credentials (credential_type, identifier_normalized)
    WHERE is_verified = TRUE AND detached_at IS NULL;

-- Fast lookup by user
CREATE INDEX idx_credentials_user ON user_credentials (user_id);

-- Fast lookup by identifier (login flow)
CREATE INDEX idx_credentials_lookup
    ON user_credentials (credential_type, identifier_normalized)
    WHERE detached_at IS NULL;

-- ============================================================
-- 2. credential_changes — audit log for credential operations
-- ============================================================
CREATE TABLE credential_changes (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id),
    credential_id UUID REFERENCES user_credentials(id),
    change_type TEXT NOT NULL,
    old_value TEXT,
    new_value TEXT,
    reason TEXT,
    performed_by UUID,
    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_credential_changes_user ON credential_changes (user_id);
CREATE INDEX idx_credential_changes_ts ON credential_changes (created_at DESC);

-- ============================================================
-- 3. account_merges — merge tracking for rollback support
-- ============================================================
CREATE TABLE account_merges (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    survivor_id UUID NOT NULL REFERENCES users(id),
    donor_id UUID NOT NULL,

    initiated_by TEXT NOT NULL,
    admin_id UUID,

    credentials_moved INT NOT NULL DEFAULT 0,
    records_migrated JSONB NOT NULL DEFAULT '{}',

    donor_snapshot JSONB NOT NULL,

    status TEXT NOT NULL DEFAULT 'completed',
    rolled_back_at TIMESTAMPTZ,
    rollback_reason TEXT,

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_merges_survivor ON account_merges (survivor_id);
CREATE INDEX idx_merges_donor ON account_merges (donor_id);

-- Redirect table (for cached references to donor_id)
CREATE TABLE identity_redirects (
    old_id UUID PRIMARY KEY,
    new_id UUID NOT NULL REFERENCES users(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

-- ============================================================
-- 4. recovery_contacts — pre-designated recovery contacts
-- ============================================================
CREATE TABLE recovery_contacts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    contact_user_id UUID REFERENCES users(id),
    contact_phone TEXT NOT NULL,
    contact_name TEXT NOT NULL,
    relationship TEXT NOT NULL,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT max_recovery_contacts UNIQUE (user_id, contact_phone)
);

CREATE INDEX idx_recovery_contacts_user ON recovery_contacts (user_id) WHERE is_active = TRUE;

-- ============================================================
-- 5. recovery_attempts — audit trail for recovery operations
-- ============================================================
CREATE TABLE recovery_attempts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id),
    method TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',

    cooling_until TIMESTAMPTZ,

    verification_data JSONB,

    reviewed_by UUID,
    review_notes TEXT,

    ip_address TEXT,
    user_agent TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    resolved_at TIMESTAMPTZ
);

CREATE INDEX idx_recovery_attempts_user ON recovery_attempts (user_id);
CREATE INDEX idx_recovery_attempts_pending ON recovery_attempts (status) WHERE status = 'pending';

-- ============================================================
-- 6. Migrate existing credentials from users table
-- ============================================================
-- Migrate phone credentials
INSERT INTO user_credentials (user_id, credential_type, identifier, identifier_normalized, is_verified, verified_at, is_primary, created_at, updated_at)
SELECT id, 'phone', phone, phone, phone_verified, CASE WHEN phone_verified THEN created_at ELSE NULL END, TRUE, created_at, updated_at
FROM users
WHERE phone IS NOT NULL AND phone != '';

-- Migrate email credentials (skip placeholder emails)
INSERT INTO user_credentials (user_id, credential_type, identifier, identifier_normalized, is_verified, verified_at, is_primary, created_at, updated_at)
SELECT id, 'email', email, LOWER(email), email_verified, CASE WHEN email_verified THEN created_at ELSE NULL END, TRUE, created_at, updated_at
FROM users
WHERE email IS NOT NULL AND email != '' AND email NOT LIKE '%@treato.local';

-- Migrate passkey credentials from webauthn_credentials JSONB
INSERT INTO user_credentials (user_id, credential_type, identifier, identifier_normalized, is_verified, verified_at, is_primary, metadata, created_at, updated_at)
SELECT
    u.id,
    'passkey',
    cred->>'id',
    cred->>'id',
    TRUE,
    (cred->>'created_at')::TIMESTAMPTZ,
    FALSE,
    jsonb_build_object('name', cred->>'name', 'credential_data', cred->>'credential_data'),
    (cred->>'created_at')::TIMESTAMPTZ,
    COALESCE((cred->>'last_used')::TIMESTAMPTZ, (cred->>'created_at')::TIMESTAMPTZ)
FROM users u, jsonb_array_elements(u.webauthn_credentials) AS cred
WHERE jsonb_array_length(u.webauthn_credentials) > 0;
