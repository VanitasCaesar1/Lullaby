-- Deleting an organization that has a held custom role failed (found 5 Nov 2026 by
-- `deleting_an_org_with_held_custom_roles_cascades`): "update or delete on table
-- "organization_custom_roles" violates foreign key constraint
-- "organization_member_custom_ro_organization_id_custom_role__fkey"".
--
-- Migration 095 expected the holder-to-role key's default NO ACTION to check "at the end of the
-- statement", after the organization delete had cascaded to both the roles and the members' holder
-- rows. It does not: the delete of an organization runs each cascade as its own inner statement,
-- so the role rows are deleted, and the NO ACTION check fires, before the member cascade has
-- removed the holder rows.
--
-- Fix: the same key, `DEFERRABLE INITIALLY DEFERRED`. The check moves to commit, when the
-- organization delete has removed roles and holder rows alike. Deleting a role that a member still
-- holds stays refused by the database (at commit), as 095 intended; the application's
-- `409 role_in_use` still answers first. It is not `ON DELETE CASCADE`: that would let a direct
-- role delete silently strip the role from its holders, which docs/ORG_ROLES.md says must never
-- happen (a held role is refused).
--
-- 095 is applied in production and its file is never edited; this drops and re-adds the
-- constraint, and running it again leaves the same constraint.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   ALTER TABLE organization_member_custom_roles
--       DROP CONSTRAINT IF EXISTS organization_member_custom_ro_organization_id_custom_role__fkey;
--   ALTER TABLE organization_member_custom_roles
--       ADD CONSTRAINT organization_member_custom_ro_organization_id_custom_role__fkey
--       FOREIGN KEY (organization_id, custom_role_id)
--       REFERENCES organization_custom_roles (organization_id, id);
-- and remove 107 from _sqlx_migrations (deleting an organization with a held role fails again).

ALTER TABLE organization_member_custom_roles
    DROP CONSTRAINT IF EXISTS organization_member_custom_ro_organization_id_custom_role__fkey;
ALTER TABLE organization_member_custom_roles
    ADD CONSTRAINT organization_member_custom_ro_organization_id_custom_role__fkey
    FOREIGN KEY (organization_id, custom_role_id)
    REFERENCES organization_custom_roles (organization_id, id)
    DEFERRABLE INITIALLY DEFERRED;
