-- Section 17: Session Management — Per-App Limits & FIFO Eviction
-- Adds app_source tracking on sessions and max_sessions_per_user on oauth_clients.

-- ============================================================
-- 1. Session app tracking
-- ============================================================

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS app_source TEXT,   -- 'mobile', 'website', 'clinic', 'ads', 'admin', 'watch', 'clinic-mobile'
    ADD COLUMN IF NOT EXISTS client_id TEXT;     -- References oauth_clients.id (nullable for direct logins)

-- Index for per-app session counting + FIFO eviction
CREATE INDEX IF NOT EXISTS idx_sessions_user_app
    ON sessions (user_id, app_source, created_at)
    WHERE is_revoked = FALSE;

-- Index for client_id lookups
CREATE INDEX IF NOT EXISTS idx_sessions_client_id
    ON sessions (client_id)
    WHERE client_id IS NOT NULL;

-- ============================================================
-- 2. Per-app session limit on oauth_clients
-- ============================================================

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS max_sessions_per_user INTEGER DEFAULT 5;

-- Set per-app limits based on Section 17.2 spec:
-- mobile: 3, clinic-mobile: 2, website: 5, clinic: 3, watch: 5, ads: 3, admin: 2
UPDATE oauth_clients SET max_sessions_per_user = 3 WHERE id = 'treato-mobile';
UPDATE oauth_clients SET max_sessions_per_user = 2 WHERE id = 'treato-clinic-mobile';
UPDATE oauth_clients SET max_sessions_per_user = 5 WHERE id = 'treato-website';
UPDATE oauth_clients SET max_sessions_per_user = 3 WHERE id = 'treato-clinic';
UPDATE oauth_clients SET max_sessions_per_user = 5 WHERE id = 'treato-watch';
UPDATE oauth_clients SET max_sessions_per_user = 3 WHERE id = 'treato-ads';
UPDATE oauth_clients SET max_sessions_per_user = 2 WHERE id = 'treato-admin';
