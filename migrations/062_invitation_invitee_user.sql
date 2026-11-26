-- An invitation an organization admin made by naming an account (`POST
-- /organizations/:id/members` with `user_id`) rather than typing an address. The invitation is
-- still addressed to the account's email (`invitee_identifier`, which acceptance matches), but
-- the inviter never learns that address: every response shows this account id in its place.
-- NULL: an invitation to an address the inviter typed.
ALTER TABLE organization_invitations ADD COLUMN IF NOT EXISTS invitee_user_id UUID;
--
-- Rollback note: roll the code back first (old code ignores the column), then
--   ALTER TABLE organization_invitations DROP COLUMN invitee_user_id;
