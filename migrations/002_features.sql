-- Treato ID: Feature additions migration
-- 1. Webhooks persistence
-- 2. User groups/teams
-- 3. Client branding
-- 4. Session binding (device fingerprint)
-- 5. Cleanup indexes for retention worker

-- ============================================================
-- 1. Webhooks (persistent config + delivery log)
-- ============================================================

CREATE TABLE webhooks (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    url TEXT NOT NULL,
    secret TEXT NOT NULL,
    events JSONB NOT NULL DEFAULT '[]',
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    max_retries INTEGER NOT NULL DEFAULT 3,
    timeout_secs INTEGER NOT NULL DEFAULT 30,
    description TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID NOT NULL
);

CREATE TABLE webhook_deliveries (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    webhook_id UUID NOT NULL REFERENCES webhooks(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload JSONB NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    status_code INTEGER,
    response_body TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    delivered_at TIMESTAMPTZ
);
CREATE INDEX idx_webhook_deliveries_webhook ON webhook_deliveries (webhook_id);
CREATE INDEX idx_webhook_deliveries_created ON webhook_deliveries (created_at DESC);

-- ============================================================
-- 2. User Groups / Teams
-- ============================================================

CREATE TABLE groups (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    name TEXT NOT NULL,
    description TEXT,
    avatar_url TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE group_members (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    group_id UUID NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role TEXT NOT NULL DEFAULT 'member',
    joined_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (group_id, user_id)
);
CREATE INDEX idx_group_members_user ON group_members (user_id);
CREATE INDEX idx_group_members_group ON group_members (group_id);

-- ============================================================
-- 3. Client Branding
-- ============================================================

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS primary_color TEXT,
    ADD COLUMN IF NOT EXISTS background_color TEXT,
    ADD COLUMN IF NOT EXISTS accent_color TEXT,
    ADD COLUMN IF NOT EXISTS custom_css_url TEXT,
    ADD COLUMN IF NOT EXISTS favicon_url TEXT,
    ADD COLUMN IF NOT EXISTS login_message TEXT;

-- ============================================================
-- 4. Session Binding (device fingerprint)
-- ============================================================

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS device_fingerprint TEXT;

-- ============================================================
-- 5. Cleanup indexes for retention worker
-- ============================================================

CREATE INDEX IF NOT EXISTS idx_tokens_expires ON tokens (expires_at) WHERE revoked = FALSE;
CREATE INDEX IF NOT EXISTS idx_auth_codes_expires ON authorization_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_device_codes_expires ON device_codes (expires_at);
CREATE INDEX IF NOT EXISTS idx_email_verify_expires ON email_verifications (expires_at);
CREATE INDEX IF NOT EXISTS idx_pw_reset_expires ON password_resets (expires_at);
CREATE INDEX IF NOT EXISTS idx_login_attempts_ts ON login_attempts (timestamp DESC);
