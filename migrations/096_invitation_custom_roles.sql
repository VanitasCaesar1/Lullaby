-- Custom roles on invitations (docs/designs/console-team-roles-and-custom-roles.md, Part B, row
-- OR4): an invitation may name custom roles of its organization (migration 095) next to its
-- template roles.
--
-- The column is a plain array of role ids, not a foreign key: a role can be deleted after the
-- invitation was written, and accepting skips a role that no longer exists, belongs to another
-- organization, or holds an administrative scope by then (nobody with owner authority is present
-- at accept). The invitation's template `role_ids` is unchanged.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   ALTER TABLE organization_invitations DROP COLUMN custom_role_ids;
-- and remove 096 from _sqlx_migrations. Pending invitations keep their custom roles until they are
-- accepted or expire; the rollback drops them, so the invitee then gets no custom role.

ALTER TABLE organization_invitations
    ADD COLUMN IF NOT EXISTS custom_role_ids UUID[] NOT NULL DEFAULT '{}';
