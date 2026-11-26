-- Migration 053: private metadata on organizations (Wave 2, organizations end to end).
--
-- An organization carries two JSON objects. Public metadata is `organizations.custom_data`
-- (migration 026): members and apps read it with the organization. Private metadata is this
-- column: it is for the server and platform admins only and is never part of an organization
-- response, a token or an export that members can reach. Both are written only by platform
-- admins (`PUT /admin/organizations/:org_id/metadata`), each capped at 16 KiB by the handler.
--
-- ROLLBACK (manual; migrations are append-only):
--   ALTER TABLE organizations DROP COLUMN private_metadata;

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS private_metadata JSONB NOT NULL DEFAULT '{}'::jsonb;
