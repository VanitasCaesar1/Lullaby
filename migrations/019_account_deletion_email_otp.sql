-- Deletion codes can also go to a verified email, for accounts that have no
-- verified phone (email + password, Google or Apple sign-in). SMS codes are
-- held by the SMS provider; email codes are stored here as a salted hash.
-- phone_hash now holds the hash of whichever destination was used, so the
-- per-destination rate limit covers both channels.
ALTER TABLE account_deletion_otp_challenges
    ADD COLUMN channel TEXT NOT NULL DEFAULT 'sms' CHECK (channel IN ('sms', 'email')),
    ADD COLUMN email TEXT,
    ADD COLUMN code_hash TEXT,
    ALTER COLUMN phone_e164 DROP NOT NULL;

ALTER TABLE account_deletion_otp_challenges
    ADD CONSTRAINT account_deletion_otp_destination CHECK (
        (channel = 'sms' AND phone_e164 IS NOT NULL AND email IS NULL AND code_hash IS NULL)
        OR (channel = 'email' AND email IS NOT NULL AND phone_e164 IS NULL AND code_hash IS NOT NULL)
    );

COMMENT ON COLUMN account_deletion_otp_challenges.phone_hash IS
    'Hash of the destination (phone or email); drives the per-destination rate limit';
