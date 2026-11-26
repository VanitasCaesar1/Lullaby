-- Enterprise SSO phase E, E1b: who granted a role and who suspended a seat or an account
-- (docs/designs/enterprise-sso-scim-phase-e.md, review fixes B1, B2, S5, S6).
--
-- `organization_member_roles.granted_via` says whether a role row was written by a person
-- (`manual`: the console, an invitation, JIT, backendgo, an ownership transfer) or by the
-- directory (`idp`, from E8). Existing rows are `manual`. A seat is exempt from the directory
-- when its person owns the organization, holds an `owner` row, or holds an `admin` row that is
-- `manual`; that is read from this table alone.
--
-- `organization_members.suspended_source` says who suspended a seat. No code wrote a suspended
-- seat before phase E, so the backfill touches no row in practice; it labels any that exists
-- `admin`. A suspended seat with no label also reads as `admin`. The authz triggers compare only
-- role, roles and status, so neither this backfill nor a later label change queues a seat.
--
-- `user_suspensions.source` and `org_id` say who suspended an account and for which organization
-- a directory suspension was made, so a directory reactivation never lifts an administrator's
-- suspension (B2). Existing rows are `admin`.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   ALTER TABLE user_suspensions DROP COLUMN IF EXISTS org_id, DROP COLUMN IF EXISTS source;
--   ALTER TABLE organization_members DROP COLUMN IF EXISTS suspended_source;
--   ALTER TABLE organization_member_roles DROP COLUMN IF EXISTS granted_via;
-- and remove 093 from _sqlx_migrations. Adding the columns with a default fires no row trigger
-- that queues anything.

ALTER TABLE organization_member_roles
    ADD COLUMN IF NOT EXISTS granted_via TEXT NOT NULL DEFAULT 'manual'
        CHECK (granted_via IN ('manual', 'idp'));

ALTER TABLE organization_members
    ADD COLUMN IF NOT EXISTS suspended_source TEXT
        CHECK (suspended_source IN ('admin', 'directory'));

UPDATE organization_members SET suspended_source = 'admin'
 WHERE status = 'suspended' AND suspended_source IS NULL;

ALTER TABLE user_suspensions
    ADD COLUMN IF NOT EXISTS source TEXT NOT NULL DEFAULT 'admin'
        CHECK (source IN ('admin', 'directory')),
    ADD COLUMN IF NOT EXISTS org_id UUID;
