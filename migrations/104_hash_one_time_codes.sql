-- One-time codes are stored as SHA-256 hashes, and the two replay values are sealed. Schema
-- hardening TRE-98 (design docs/designs/schema-hardening-2026-11.md in backendgo, D6), 4 Nov 2026.
--
-- A database read (a backup, a replica, a stray SELECT) used to yield live secrets:
--   authorization_codes.code               (primary key; redeemable for tokens for 120 seconds)
--   email_verifications.token              (verifies an email address)
--   device_codes.device_code               (the device grant's polling secret)
--   health_otp_challenges.authorization_code
-- Each is now `encode(sha256(convert_to(col, 'UTF8')), 'hex')`, the same function as
-- `treato_common::sha256_hex`; the stores hash what a client sends and look the row up by that.
-- Rows written before the deploy are hashed here, so a code issued a moment before it still
-- redeems. `device_codes.user_code` is deliberately not hashed (8 characters, shown on screen,
-- 10 minutes: an unkeyed hash adds nothing).
--
-- Two values the service has to read back are sealed with SecretBox (AES-256-GCM,
-- SECRETS_MASTER_KEYS) instead of hashed:
--   health_otp_challenges.authorization_code_sealed  the raw code, so a repeated verify with the
--       same idempotency key returns the same code. Associated data
--       `health_otp_challenges.authorization_code:<challenge id>`.
--   authorization_codes.exchange_response_sealed     the issued token pair for the 120-second
--       recovery window. Associated data `authorization_codes.exchange_response:<code hash>`.
-- The jsonb `exchange_response` is nulled here and no longer written; it is dropped in a later
-- migration. A code exchanged just before the deploy loses only its 120-second recovery. A Health
-- challenge verified just before the deploy has a hash and no sealed code, so a retry of that one
-- verify gets 409 transaction_already_completed instead of the same code.
--
-- Rollback note (manual; migrations are append-only): the hash is one way and every code is
-- short-lived (2 to 10 minutes, 24 hours for an email verification link). Roll the code back first;
-- codes issued under 104 stop working and are reissued. Then
--   ALTER TABLE health_otp_challenges DROP COLUMN authorization_code_sealed;
--   ALTER TABLE authorization_codes DROP COLUMN exchange_response_sealed;
-- and remove 104 from _sqlx_migrations.

UPDATE authorization_codes
   SET code = encode(sha256(convert_to(code, 'UTF8')), 'hex');

UPDATE email_verifications
   SET token = encode(sha256(convert_to(token, 'UTF8')), 'hex');

UPDATE device_codes
   SET device_code = encode(sha256(convert_to(device_code, 'UTF8')), 'hex');

UPDATE health_otp_challenges
   SET authorization_code = encode(sha256(convert_to(authorization_code, 'UTF8')), 'hex')
 WHERE authorization_code IS NOT NULL;

ALTER TABLE health_otp_challenges ADD COLUMN IF NOT EXISTS authorization_code_sealed TEXT;
ALTER TABLE authorization_codes ADD COLUMN IF NOT EXISTS exchange_response_sealed TEXT;

UPDATE authorization_codes SET exchange_response = NULL WHERE exchange_response IS NOT NULL;
