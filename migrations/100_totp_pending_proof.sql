-- Step-up review N1 (3 Nov 2026): a pending authenticator secret is not a second factor until
-- the account proves it may add one.
--
-- `totp_pending_at` is when the pending secret was stored (it works for 15 minutes; NULL on an
-- enabled secret, a rotated one and every row that existed before this migration, so an old
-- pending secret is simply asked for again). `totp_pending_proven` records that setup spent a
-- `factor_enrol` proof for this secret, which an account that has a passkey needs before the
-- secret can be switched on.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads the columns), then
--   ALTER TABLE users DROP COLUMN IF EXISTS totp_pending_proven;
--   ALTER TABLE users DROP COLUMN IF EXISTS totp_pending_at;
-- and remove 100 from _sqlx_migrations.

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_pending_proven BOOLEAN NOT NULL DEFAULT FALSE;
