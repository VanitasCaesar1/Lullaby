-- Treato ID: Security hardening features
-- 1. Account lockout with progressive delays
-- 2. Refresh token rotation (family tracking)
-- 3. CSRF protection (stateless double-submit)
-- 4. IP-based suspicious login detection
-- 5. Admin impersonation

-- ============================================================
-- 1. Account Lockout (progressive delays)
-- ============================================================

CREATE TABLE account_lockouts (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    consecutive_lockouts INTEGER NOT NULL DEFAULT 0,
    last_lockout_at TIMESTAMPTZ,
    last_failed_at TIMESTAMPTZ,
    total_failed_attempts INTEGER NOT NULL DEFAULT 0
);

-- ============================================================
-- 2. Refresh Token Families (rotation + replay detection)
-- ============================================================

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS family_id UUID,
    ADD COLUMN IF NOT EXISTS rotated_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS is_revoked BOOLEAN NOT NULL DEFAULT FALSE;

CREATE INDEX IF NOT EXISTS idx_sessions_family ON sessions (family_id) WHERE family_id IS NOT NULL;

-- ============================================================
-- 4. User Known IPs (suspicious login detection)
-- ============================================================

CREATE TABLE user_known_ips (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address TEXT NOT NULL,
    first_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_seen TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    login_count INTEGER NOT NULL DEFAULT 1,
    is_trusted BOOLEAN NOT NULL DEFAULT FALSE,
    user_agent TEXT,
    country TEXT,
    city TEXT,
    UNIQUE (user_id, ip_address)
);
CREATE INDEX idx_known_ips_user ON user_known_ips (user_id);

-- ============================================================
-- 5. Admin Impersonation Log
-- ============================================================

CREATE TABLE impersonation_logs (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    admin_id UUID NOT NULL REFERENCES users(id),
    target_user_id UUID NOT NULL REFERENCES users(id),
    reason TEXT,
    started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    ip_address TEXT,
    user_agent TEXT
);
CREATE INDEX idx_impersonation_admin ON impersonation_logs (admin_id);
CREATE INDEX idx_impersonation_target ON impersonation_logs (target_user_id);
