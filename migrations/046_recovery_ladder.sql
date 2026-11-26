-- Recovery ladder (plan step W1.2 in docs/designs/identity-authorization-program.md): a person
-- who cannot sign in proves who they are with codes to the phone and email on the account or a
-- backup code, and then sets a new password. One proof for an account without an authenticator
-- app, two different ones for an account with one. A ladder attempt is a `recovery_attempts` row
-- with method 'ladder':
--
--   proofs            the rungs already proven ('phone_code', 'email_code', 'backup_code')
--   verification_data the pending code request per rung: {"phone_code": "<request id>", ...}
--   expires_at        the attempt and its reset token end here (1 h after it starts)
--   reset_token_hash  hex SHA-256 of the token that sets the new password (same hash as
--                     one_time_tokens and password_resets); set once enough rungs are proven
--   consumed_at       when the new password was set; the token works once
--
-- Rows of the retired stub methods are untouched; the retention class from migration 043
-- (`recovery_attempts`) covers these rows too.
--
-- Rollback note: roll the code back first, then
--   DROP INDEX IF EXISTS idx_recovery_attempts_reset_token;
--   ALTER TABLE recovery_attempts DROP COLUMN proofs, DROP COLUMN expires_at,
--       DROP COLUMN reset_token_hash, DROP COLUMN consumed_at;

ALTER TABLE recovery_attempts
    ADD COLUMN proofs TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN expires_at TIMESTAMPTZ,
    ADD COLUMN reset_token_hash TEXT,
    ADD COLUMN consumed_at TIMESTAMPTZ;

CREATE UNIQUE INDEX idx_recovery_attempts_reset_token
    ON recovery_attempts (reset_token_hash) WHERE reset_token_hash IS NOT NULL;
