-- Enterprise SSO phase D, D7: what a setup link did to a draft and a test.
--
-- A draft a setup link saves or submits has no user behind it: `created_by`, `updated_by` and
-- `submitted_by` stay NULL (a link id is not a user id, and must never be written as one), and
-- `via_setup_link` names the link so the status route, the owners' mail and the console banner can
-- say "through a setup link". An owner's or admin's save clears it. A test a link starts is
-- recorded the same way: `sso_login_states.test_setup_link_id` (with `test_actor_id` left NULL)
-- and `sso_test_results.setup_link_id`, so the portal lists only the tests its own link started
-- and the finished test audits the link, not a user. No foreign keys: the audit story outlives
-- a link row.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads the columns; drafts a link saved stay valid, their user columns are NULL), then
--   ALTER TABLE sso_config_drafts DROP COLUMN IF EXISTS via_setup_link;
--   ALTER TABLE sso_login_states DROP COLUMN IF EXISTS test_setup_link_id;
--   ALTER TABLE sso_test_results DROP COLUMN IF EXISTS setup_link_id;
-- and remove 086 from _sqlx_migrations.

ALTER TABLE sso_config_drafts ADD COLUMN IF NOT EXISTS via_setup_link UUID;
ALTER TABLE sso_login_states ADD COLUMN IF NOT EXISTS test_setup_link_id UUID;
ALTER TABLE sso_test_results ADD COLUMN IF NOT EXISTS setup_link_id UUID;
CREATE INDEX IF NOT EXISTS idx_sso_test_results_link
    ON sso_test_results (setup_link_id, created_at DESC) WHERE setup_link_id IS NOT NULL;
