-- Wave 6 (protection): the keyed hash of the device a sign-in attempt came from.
--
-- `device_key` is the 16-hex `HMAC-SHA-256(PROTECTION_KEY, device fingerprint)` the stuffing
-- counters use (`crates/api/src/protection.rs`), never the fingerprint itself. It lets an operator
-- ask "which accounts did this device try" after an incident (the partial index serves that
-- lookup). A device identifier is personal data under DPDP: the hash cannot be turned back into the
-- fingerprint without the server key, and the row ages out with the rest of the sign-in history
-- (`login_history_days`). Nothing reads it to decide anything; the signals live in the cache.
-- Rotating PROTECTION_KEY only stops old values matching new ones.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- ignores the column), then
--   DROP INDEX IF EXISTS idx_login_attempts_device_key;
--   ALTER TABLE login_attempts DROP COLUMN IF EXISTS device_key;
-- and remove 077 from _sqlx_migrations.

ALTER TABLE login_attempts ADD COLUMN IF NOT EXISTS device_key TEXT;

CREATE INDEX IF NOT EXISTS idx_login_attempts_device_key
    ON login_attempts (device_key, timestamp DESC)
    WHERE device_key IS NOT NULL;
