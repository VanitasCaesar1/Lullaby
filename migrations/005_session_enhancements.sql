-- Treato ID: Session enhancements for MNC-level device tracking + geo context
-- 1. Device metadata columns on sessions
-- 2. Geographic context columns on sessions
-- 3. Index for refresh token hash lookup (token rotation)

-- ============================================================
-- 1. Device Metadata
-- ============================================================

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS device_name TEXT,
    ADD COLUMN IF NOT EXISTS device_type TEXT,
    ADD COLUMN IF NOT EXISTS os TEXT,
    ADD COLUMN IF NOT EXISTS browser TEXT;

-- ============================================================
-- 2. Geographic Context
-- ============================================================

ALTER TABLE sessions
    ADD COLUMN IF NOT EXISTS country TEXT,
    ADD COLUMN IF NOT EXISTS country_code TEXT,
    ADD COLUMN IF NOT EXISTS city TEXT;

-- ============================================================
-- 3. Refresh token hash index (speeds up token rotation lookup)
-- ============================================================

CREATE INDEX IF NOT EXISTS idx_sessions_refresh_hash ON sessions (refresh_token_hash);

-- ============================================================
-- 4. Login attempts — add device metadata columns
-- ============================================================

ALTER TABLE login_attempts
    ADD COLUMN IF NOT EXISTS device_name TEXT,
    ADD COLUMN IF NOT EXISTS device_type TEXT,
    ADD COLUMN IF NOT EXISTS os TEXT,
    ADD COLUMN IF NOT EXISTS browser TEXT;
