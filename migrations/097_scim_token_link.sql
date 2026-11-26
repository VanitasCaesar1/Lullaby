-- Enterprise SSO phase D, D8: which setup link made a SCIM token.
--
-- A token a setup link makes has no user behind it: `created_by` stays NULL (a link id is not a
-- user id, and must never be written as one), and `via_setup_link` names the link, so the portal
-- lists and revokes only the tokens its own link made, and counts how many one link has made. The
-- owners' own tokens keep a NULL here. No foreign key: the audit story outlives a link row.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads the column; tokens a link made stay valid), then
--   DROP INDEX IF EXISTS idx_scim_tokens_link;
--   ALTER TABLE scim_tokens DROP COLUMN IF EXISTS via_setup_link;
-- and remove 097 from _sqlx_migrations.

ALTER TABLE scim_tokens ADD COLUMN IF NOT EXISTS via_setup_link UUID;
CREATE INDEX IF NOT EXISTS idx_scim_tokens_link
    ON scim_tokens (via_setup_link) WHERE via_setup_link IS NOT NULL;
