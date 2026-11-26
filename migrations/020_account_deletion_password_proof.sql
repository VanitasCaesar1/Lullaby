-- Accounts with a password can confirm a deletion by re-entering it instead
-- of a code. The row records the attempt (for the 5-per-15-minutes limit)
-- and carries the resulting proof exactly like an SMS or email challenge.
ALTER TABLE account_deletion_otp_challenges
    DROP CONSTRAINT IF EXISTS account_deletion_otp_challenges_channel_check,
    DROP CONSTRAINT IF EXISTS account_deletion_otp_destination;

ALTER TABLE account_deletion_otp_challenges
    ADD CONSTRAINT account_deletion_otp_challenges_channel_check
        CHECK (channel IN ('sms', 'email', 'password')),
    ADD CONSTRAINT account_deletion_otp_destination CHECK (
        (channel = 'sms' AND phone_e164 IS NOT NULL AND email IS NULL AND code_hash IS NULL)
        OR (channel = 'email' AND email IS NOT NULL AND phone_e164 IS NULL AND code_hash IS NOT NULL)
        OR (channel = 'password' AND phone_e164 IS NULL AND email IS NULL AND code_hash IS NULL)
    );
