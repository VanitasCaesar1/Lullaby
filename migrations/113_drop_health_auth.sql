-- The Treato Health native sign-in API is gone (OTP challenges, its own code exchange and
-- refresh rotation, hosted passkey enrolment and step-up, its session list). Its tables and the
-- columns it added to `authorization_codes` go with it. Every other client keeps signing in,
-- refreshing, stepping up (`step_up_proofs`, migration 111) and listing sessions through the
-- generic routes, which never read these.
--
-- - `health_otp_challenges`, `health_session_metadata`, `health_refresh_tokens`,
--   `health_security_transactions`, `health_idempotency`: dropped with their rows.
-- - `authorization_codes.security_transaction_id` (the hosted step-up a code completed), the
--   exchange-recovery columns (`exchange_idempotency_key`, `exchange_request_hash`,
--   `exchange_response`, `exchange_response_sealed`, `exchange_recovery_expires_at`) and the
--   two summaries derived for the Health exchange (`authentication_method`, `assurance_level`):
--   only the Health code exchange read them. Every code keeps its session's `amr`, `acr` and
--   `auth_time` (migration 064), which is what `/token` copies.
-- - The retention classes of those tables (`otp_challenges`, migration 036; `idempotency_keys`,
--   migration 043) have nothing left to prune.
--
-- Rollback: not supported. Re-create the tables from migrations 016, 043 and 104 if needed; their
-- rows (short-lived challenges, refresh tokens and keys) do not come back.

DROP TABLE IF EXISTS health_otp_challenges;
DROP TABLE IF EXISTS health_session_metadata;
DROP TABLE IF EXISTS health_refresh_tokens;
DROP TABLE IF EXISTS health_security_transactions;
DROP TABLE IF EXISTS health_idempotency;

ALTER TABLE authorization_codes
    DROP COLUMN IF EXISTS authentication_method,
    DROP COLUMN IF EXISTS assurance_level,
    DROP COLUMN IF EXISTS security_transaction_id,
    DROP COLUMN IF EXISTS exchange_idempotency_key,
    DROP COLUMN IF EXISTS exchange_request_hash,
    DROP COLUMN IF EXISTS exchange_response,
    DROP COLUMN IF EXISTS exchange_response_sealed,
    DROP COLUMN IF EXISTS exchange_recovery_expires_at;

DELETE FROM retention_policies WHERE data_class IN ('otp_challenges', 'idempotency_keys');
