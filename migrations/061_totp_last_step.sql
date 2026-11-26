-- The last authenticator-app time step (Unix time / 30) accepted for this user. A code is
-- accepted only for a later step, so each code works once (RFC 6238 section 5.2).
-- NULL: no code accepted since the secret was set.
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT;
--
-- Rollback note: roll the code back first (old code ignores the column), then
--   ALTER TABLE users DROP COLUMN totp_last_step;
