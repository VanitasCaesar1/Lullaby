-- Submitting an SSO connection draft for approval (docs/designs/enterprise-sso-scim.md, Phase B,
-- commit B3a).
--
-- A draft is `editing` until someone submits it; a submit freezes the version the owners are asked
-- to approve, and any later write returns the draft to `editing` (the write is a new version, so
-- an approval of the older one cannot land on it). `submitted_by` and `submitted_at` say who asked
-- and when, for the banner and the owners' mail. Drafts that exist when this migration runs are
-- `editing`: nobody has asked an owner to look at them.
--
-- Rollback note (manual; migrations are append-only): roll the code back first. The old code
-- ignores the columns:
--   ALTER TABLE sso_config_drafts DROP COLUMN status, DROP COLUMN submitted_by,
--     DROP COLUMN submitted_at;
-- and remove 073 from _sqlx_migrations.

ALTER TABLE sso_config_drafts
    ADD COLUMN status TEXT NOT NULL DEFAULT 'editing'
        CHECK (status IN ('editing', 'submitted')),
    ADD COLUMN submitted_by UUID,
    ADD COLUMN submitted_at TIMESTAMPTZ;
