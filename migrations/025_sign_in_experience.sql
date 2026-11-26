-- Sign-in experience and per-organization MFA requirement (docs/PLAN.md Phase 4 item 2,
-- docs/LOGTO_GAP.md section 1 `sign_in_experiences` and `organizations.is_mfa_required`).
--
-- Sign-in behaviour and MFA policy become data instead of deploy-time config. One
-- global row (id = 1); a per-client row can follow later by dropping the CHECK.
--
-- Column shapes (validated in crates/common/src/sign_in_experience.rs):
--   sign_in          [{identifier: phone|email|username, verification_code, password, is_password_primary}]
--   sign_up          {identifiers: [phone|email|username], password, verify}
--   social           ["google", "apple"]
--   mfa              {factors: [totp|webauthn|backup_code],
--                     policy: no_prompt | prompt_only_at_sign_in | prompt_at_sign_in_and_sign_up | mandatory}
--   password_policy  same shape as the `[password_policy]` config section (treato_common::PasswordPolicy)
--   captcha          {provider: "none"}
--
-- The seeded row mirrors behaviour before this migration: phone and email sign in with a
-- code or a password, phone or email sign up with a code, Google and Apple, TOTP /
-- passkey / backup-code second factors prompted only at sign-in, passkey sign-in on,
-- password policy = the config defaults, no captcha.
--
-- Rollback note: `DROP TABLE sign_in_experience;` and
-- `ALTER TABLE organizations DROP COLUMN is_mfa_required;` undo this migration. Nothing
-- else reads either yet except /identify, /password/policy and the admin and public
-- sign-in-experience endpoints; roll the code back first or those return 500. The
-- application keeps working from the same defaults once the code is rolled back.

CREATE TABLE IF NOT EXISTS sign_in_experience (
    id SMALLINT PRIMARY KEY CHECK (id = 1),
    sign_in JSONB NOT NULL,
    sign_up JSONB NOT NULL,
    social JSONB NOT NULL,
    mfa JSONB NOT NULL,
    passkey_sign_in BOOLEAN NOT NULL DEFAULT TRUE,
    password_policy JSONB NOT NULL,
    captcha JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by UUID NULL
);

INSERT INTO sign_in_experience (id, sign_in, sign_up, social, mfa, passkey_sign_in, password_policy, captcha)
VALUES (
    1,
    '[{"identifier":"phone","verification_code":true,"password":true,"is_password_primary":false},
      {"identifier":"email","verification_code":true,"password":true,"is_password_primary":false}]'::jsonb,
    '{"identifiers":["phone","email"],"password":false,"verify":true}'::jsonb,
    '["google","apple"]'::jsonb,
    '{"factors":["totp","webauthn","backup_code"],"policy":"prompt_only_at_sign_in"}'::jsonb,
    TRUE,
    '{"min_length":8,"max_length":128,"require_uppercase":true,"require_lowercase":true,"require_digit":true,"require_special":false,"password_history_count":5,"max_age_days":0,"expiry_warning_days":14}'::jsonb,
    '{"provider":"none"}'::jsonb
)
ON CONFLICT (id) DO NOTHING;

ALTER TABLE organizations ADD COLUMN IF NOT EXISTS is_mfa_required BOOLEAN NOT NULL DEFAULT FALSE;
