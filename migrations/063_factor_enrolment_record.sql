-- How each second factor was enrolled. `passkeys.created_at` is already the passkey's enrolment
-- time; the authenticator app gets its own. `*_enrolled_amr` is the `amr` of the session that
-- enrolled the factor (NULL when the enrolment came from a sign-in's enrolment token, which has
-- no session, or before this migration).
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS enrolled_amr TEXT[];
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_amr TEXT[];
--
-- Rollback note: roll the code back first (old code ignores the columns), then
--   ALTER TABLE passkeys DROP COLUMN enrolled_amr;
--   ALTER TABLE users DROP COLUMN totp_enrolled_at, DROP COLUMN totp_enrolled_amr;
