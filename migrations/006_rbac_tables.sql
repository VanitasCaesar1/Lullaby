-- Treato ID: RBAC tables for centralized role & permission management
-- These tables are the source of truth for roles and permissions across the ecosystem.

-- ============================================
-- Permission definitions (seeded, rarely changes)
-- ============================================

CREATE TABLE IF NOT EXISTS permissions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,          -- e.g. 'appointments:create'
    description TEXT,                    -- e.g. 'Create new appointments'
    category TEXT NOT NULL DEFAULT '',   -- 'healthcare', 'social', 'ads', 'admin', 'platform'
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_permissions_category ON permissions (category);

-- ============================================
-- Role definitions
-- ============================================

CREATE TABLE IF NOT EXISTS roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,                  -- e.g. 'doctor', 'staff', 'campaign_manager'
    display_name TEXT NOT NULL,          -- e.g. 'Doctor', 'Staff Member'
    description TEXT,
    org_type TEXT,                       -- NULL = global role, 'clinic' / 'hospital' / 'advertiser_org'
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    is_system BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (name, org_type)
);

-- ============================================
-- Role → Permission mapping
-- ============================================

CREATE TABLE IF NOT EXISTS role_permissions (
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    permission_id UUID NOT NULL REFERENCES permissions(id) ON DELETE CASCADE,
    PRIMARY KEY (role_id, permission_id)
);
CREATE INDEX idx_role_perms_role ON role_permissions (role_id);

-- ============================================
-- User global roles (a user can have multiple: user + doctor + creator)
-- ============================================

CREATE TABLE IF NOT EXISTS user_global_roles (
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    granted_by UUID,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (user_id, role_id)
);
CREATE INDEX idx_user_global_roles_user ON user_global_roles (user_id);

-- ============================================
-- Extend existing tables for RBAC support
-- ============================================

-- Add roles JSONB to organization_members (supports multiple roles per member)
ALTER TABLE organization_members ADD COLUMN IF NOT EXISTS roles JSONB NOT NULL DEFAULT '["member"]';

-- Add org_id to sessions for org-scoped token refresh (Gap 7)
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS org_id UUID;
ALTER TABLE sessions ADD COLUMN IF NOT EXISTS org_type TEXT;
CREATE INDEX IF NOT EXISTS idx_sessions_org ON sessions (org_id) WHERE org_id IS NOT NULL;

-- Add login method tracking to users
ALTER TABLE users ADD COLUMN IF NOT EXISTS has_password BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS passkey_count INTEGER NOT NULL DEFAULT 0;

-- Add login_methods to oauth_clients (which methods each client supports)
ALTER TABLE oauth_clients ADD COLUMN IF NOT EXISTS login_methods JSONB DEFAULT '["phone_otp"]';

-- Note: refresh tokens are stored in the sessions table (refresh_token_hash column).
-- org_id was already added to sessions above for org-scoped refresh.
