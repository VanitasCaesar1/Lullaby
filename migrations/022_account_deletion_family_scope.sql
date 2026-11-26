-- A "family" proof confirms deleting one managed family profile in Treato
-- Health. It is minted only for the "request" action (checked in code).
ALTER TABLE account_deletion_otp_challenges
    DROP CONSTRAINT IF EXISTS account_deletion_otp_challenges_scope_check;

ALTER TABLE account_deletion_otp_challenges
    ADD CONSTRAINT account_deletion_otp_challenges_scope_check
        CHECK (scope IN ('health', 'account', 'family'));
