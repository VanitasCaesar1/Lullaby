-- Where each second factor and each phone came from, so an organization's IdP (or the hospital's
-- mailbox) cannot pass for the person (docs/designs/enterprise-sso-scim.md §A.9, commit A11).
--
-- Migration 063 already added `passkeys.enrolled_amr`, `users.totp_enrolled_at` and
-- `users.totp_enrolled_amr`; they are repeated with IF NOT EXISTS so this file stands on its own.
-- `*_enrolled_sso_org_id` is the organization binding of the session that enrolled the factor,
-- `*_enrolled_via_factor` the session's `auth_factor_ref` (`passkey:<credential id hex>`, `totp`,
-- `phone:<credential id>`), `*_enrolled_via_enrol_token` whether the sign-in's enrolment-only
-- token enrolled it (written by A14; false until then).
--
-- A phone is a `user_credentials` row of type `phone`. `attached_proof` says how it was proved when
-- it was attached: `sms_signup` (the account was created by a phone code), `password`, `phone` (a
-- code to an existing phone), `email` (a code to the mailbox), `none` (`add_credential`, nothing
-- proved), `legacy` (the row existed when this migration ran). It defaults to NULL and NULL never
-- anchors. `attached_via_factor` is the `auth_factor_ref` of the attaching session, read only for
-- the proof `phone`, so a phone cannot launder itself: a phone attached with a code to a phone
-- that was not anchored is not anchored either.
--
-- `sessions.auth_factor_ref` is the factor that signed the session in: set by a passkey sign-in, a
-- TOTP second factor and a phone-code sign-in, NULL otherwise.
--
-- `organizations.enterprise_started_at` is when the org first saved an SSO configuration. Orgs
-- that already have one get their `created_at`, which is before this migration: nothing their old
-- connection could have influenced counts as anchored.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- ignores every column), then
--   ALTER TABLE passkeys DROP COLUMN enrolled_sso_org_id, DROP COLUMN enrolled_via_factor,
--     DROP COLUMN enrolled_via_enrol_token;
--   ALTER TABLE users DROP COLUMN totp_enrolled_sso_org_id, DROP COLUMN totp_enrolled_via_factor,
--     DROP COLUMN totp_enrolled_via_enrol_token;
--   ALTER TABLE user_credentials DROP COLUMN attached_amr, DROP COLUMN attached_sso_org_id,
--     DROP COLUMN attached_proof, DROP COLUMN attached_via_factor;
--   ALTER TABLE sessions DROP COLUMN auth_factor_ref;
--   ALTER TABLE organizations DROP COLUMN enterprise_started_at;
-- and remove 067 from _sqlx_migrations. Dropping `enterprise_started_at` loses the start times.

ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS enrolled_amr TEXT[];
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS enrolled_sso_org_id UUID;
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS enrolled_via_factor TEXT;
ALTER TABLE passkeys ADD COLUMN IF NOT EXISTS enrolled_via_enrol_token BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_amr TEXT[];
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_sso_org_id UUID;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_via_factor TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_enrolled_via_enrol_token BOOLEAN NOT NULL DEFAULT FALSE;

ALTER TABLE user_credentials ADD COLUMN attached_amr TEXT[];
ALTER TABLE user_credentials ADD COLUMN attached_sso_org_id UUID;
ALTER TABLE user_credentials ADD COLUMN attached_proof TEXT
    CHECK (attached_proof IN ('sms_signup', 'password', 'phone', 'email', 'none', 'legacy'));
ALTER TABLE user_credentials ADD COLUMN attached_via_factor TEXT;
UPDATE user_credentials SET attached_proof = 'legacy' WHERE credential_type = 'phone';

ALTER TABLE sessions ADD COLUMN auth_factor_ref TEXT;

ALTER TABLE organizations ADD COLUMN enterprise_started_at TIMESTAMPTZ;
UPDATE organizations SET enterprise_started_at = created_at
 WHERE sso_config IS NOT NULL AND sso_config <> 'null'::jsonb;
