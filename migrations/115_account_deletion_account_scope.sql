-- Deletion proofs confirm one thing: deleting the whole account with `DELETE /account`
-- (scope `account`, action `request`). The Treato Health scopes (`health`: its data only,
-- `family`: one managed family profile, migrations 018 and 022) and the `cancel` action (undoing
-- a deletion scheduled by Treato's backend) had no consumer here and are gone from the code.
--
-- Unused challenges and proofs of the removed scopes or action are deleted (they live five
-- minutes); the CHECKs then allow only `account` and `request`.
--
-- Rollback: re-add the old CHECKs:
--   ALTER TABLE account_deletion_otp_challenges
--       DROP CONSTRAINT account_deletion_otp_challenges_scope_check,
--       DROP CONSTRAINT account_deletion_otp_challenges_action_check,
--       ADD CONSTRAINT account_deletion_otp_challenges_scope_check
--           CHECK (scope IN ('health', 'account', 'family')),
--       ADD CONSTRAINT account_deletion_otp_challenges_action_check
--           CHECK (action IN ('request', 'cancel'));

DELETE FROM account_deletion_otp_challenges
    WHERE scope <> 'account' OR action <> 'request';

ALTER TABLE account_deletion_otp_challenges
    DROP CONSTRAINT IF EXISTS account_deletion_otp_challenges_scope_check,
    DROP CONSTRAINT IF EXISTS account_deletion_otp_challenges_action_check;

ALTER TABLE account_deletion_otp_challenges
    ADD CONSTRAINT account_deletion_otp_challenges_scope_check CHECK (scope = 'account'),
    ADD CONSTRAINT account_deletion_otp_challenges_action_check CHECK (action = 'request');
