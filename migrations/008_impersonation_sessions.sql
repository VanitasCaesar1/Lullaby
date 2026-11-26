-- Migration 008: Impersonation sessions table
-- Tracks admin impersonation sessions for HIPAA audit compliance.
-- See RBAC_AND_LOGIN_PLAN.md Section 16.3

CREATE TABLE IF NOT EXISTS impersonation_sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    impersonator_id UUID NOT NULL REFERENCES users(id),
    target_user_id  UUID NOT NULL REFERENCES users(id),
    reason          TEXT NOT NULL CHECK (char_length(reason) >= 10),

    -- Scoping
    org_id          UUID REFERENCES organizations(id),

    -- Lifecycle
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at      TIMESTAMPTZ NOT NULL,
    ended_at        TIMESTAMPTZ,
    end_reason      TEXT,  -- 'manual', 'expired', 'revoked_by_admin'

    -- Security context
    ip_address      INET NOT NULL,
    user_agent      TEXT NOT NULL,

    -- Token tracking
    access_token_jti UUID NOT NULL,

    -- Constraints
    CONSTRAINT impersonation_not_self CHECK (impersonator_id != target_user_id),
    CONSTRAINT impersonation_max_duration CHECK (expires_at <= created_at + INTERVAL '60 minutes')
);

-- Indexes
CREATE INDEX idx_impersonation_sessions_impersonator ON impersonation_sessions(impersonator_id);
CREATE INDEX idx_impersonation_sessions_target ON impersonation_sessions(target_user_id);
CREATE INDEX idx_impersonation_sessions_active ON impersonation_sessions(ended_at) WHERE ended_at IS NULL;
CREATE INDEX idx_impersonation_sessions_created ON impersonation_sessions(created_at);

-- Extend audit_logs with impersonation context
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS impersonator_id UUID;
ALTER TABLE audit_logs ADD COLUMN IF NOT EXISTS impersonation_session_id UUID;
CREATE INDEX IF NOT EXISTS idx_audit_logs_impersonator ON audit_logs(impersonator_id) WHERE impersonator_id IS NOT NULL;
