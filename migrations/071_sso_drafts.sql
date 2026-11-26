-- Drafts of an organization's SSO connection, and the versions that name them
-- (docs/designs/enterprise-sso-scim.md, Phase B, commit B1).
--
-- Until now configure and metadata refresh wrote `organizations.sso_config`, the live connection, at
-- once. From B1 they write a draft; `organizations.sso_config` changes only when a draft is approved
-- (published), when the connection is removed, and when a secret in it is re-sealed on a key rotation.
--
-- `organizations.sso_version_seq` is bumped by every draft write and becomes the draft's `version`, so
-- a version never repeats, even after a draft is discarded or the connection is removed.
-- `sso_config_version` is the version of the draft last approved (0 for a connection that existed
-- before this migration); a draft records the live version it was started against in `base_version`.
-- `sso_approved_at` and `sso_approved_by` say when and by whom; a connection that existed before this
-- migration is stamped now, with no approver.
--
-- `sso_config_drafts.config` is the same JSON as `organizations.sso_config`. Its secret keys are sealed
-- with the associated data `sso_config_draft:<organization id>:<key>`, so a sealed draft cannot be
-- moved into the live column or another organization's draft.
--
-- Rollback note (manual; migrations are append-only): roll the code back first. The old code ignores
-- every column and never reads the table. A draft that was not approved is lost with it:
--   DROP TABLE sso_config_drafts;
--   ALTER TABLE organizations DROP COLUMN sso_config_version, DROP COLUMN sso_version_seq,
--     DROP COLUMN sso_approved_at, DROP COLUMN sso_approved_by;
-- and remove 071 from _sqlx_migrations.

ALTER TABLE organizations ADD COLUMN sso_config_version BIGINT NOT NULL DEFAULT 0;
ALTER TABLE organizations ADD COLUMN sso_version_seq BIGINT NOT NULL DEFAULT 0;
ALTER TABLE organizations ADD COLUMN sso_approved_at TIMESTAMPTZ;
ALTER TABLE organizations ADD COLUMN sso_approved_by UUID;

UPDATE organizations
   SET sso_approved_at = NOW()
 WHERE sso_config IS NOT NULL AND sso_config <> 'null'::jsonb;

CREATE TABLE sso_config_drafts (
    organization_id UUID PRIMARY KEY REFERENCES organizations(id) ON DELETE CASCADE,
    version         BIGINT NOT NULL,
    base_version    BIGINT NOT NULL,
    config          JSONB NOT NULL,
    created_by      UUID,
    updated_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
