-- +migrate Up
-- Extend login_attempts with login method, client, and app source tracking

ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS login_method TEXT;
ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS client_id TEXT;
ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS app_source TEXT;

-- Index for querying by login method (security analysis)
CREATE INDEX IF NOT EXISTS idx_login_attempts_login_method ON login_attempts (login_method) WHERE login_method IS NOT NULL;

-- Index for querying by app source (per-app analytics)
CREATE INDEX IF NOT EXISTS idx_login_attempts_app_source ON login_attempts (app_source) WHERE app_source IS NOT NULL;

-- Index for failed login analysis (security monitoring)
CREATE INDEX IF NOT EXISTS idx_login_attempts_failed ON login_attempts (user_id, success, timestamp) WHERE success = false;

-- +migrate Down
DROP INDEX IF EXISTS idx_login_attempts_failed;
DROP INDEX IF EXISTS idx_login_attempts_app_source;
DROP INDEX IF EXISTS idx_login_attempts_login_method;
ALTER TABLE login_attempts DROP COLUMN IF EXISTS app_source;
ALTER TABLE login_attempts DROP COLUMN IF EXISTS client_id;
ALTER TABLE login_attempts DROP COLUMN IF EXISTS login_method;
