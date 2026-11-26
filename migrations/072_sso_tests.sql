-- Test sign-ins of an organization's SSO connection (docs/designs/enterprise-sso-scim.md, Phase B,
-- commit B2).
--
-- `POST /organizations/:org_id/sso/tests` starts an IdP round trip that signs nobody in. The login
-- state it saves says what is under test (`test_target`: the `draft` or the `live` connection),
-- at which version (`test_version`: the draft's version, or `organizations.sso_config_version`)
-- and who started it (`test_actor_id`), as 069 did for re-authentication. The ACS and the OIDC
-- callback that consume such a state create no user, session, handoff, link or seat; they store
-- one masked result here (`sso_test_results`) and send the browser back to the page that started
-- the test. "Tested in 30 days" later means a `verified` row of the live version.
--
-- `result` holds only what is safe to show an administrator: the masked address, the names of the
-- attributes or claims the IdP sent, whether it said the person used more than one factor, and
-- what a sign-in would have done. Never a value, a subject or a token. The 20 newest rows of an
-- organization are kept (pruned when a row is inserted).
--
-- Rollback note (manual; migrations are append-only): roll the code back first. The old code
-- ignores the columns and never reads the table. Then
--   DROP TABLE sso_test_results;
--   ALTER TABLE sso_login_states DROP COLUMN test_target, DROP COLUMN test_version,
--     DROP COLUMN test_actor_id;
-- and remove 072 from _sqlx_migrations. A test state still in flight when the OLD code runs would
-- finish as a sign-in: roll back only when no login state is younger than ten minutes, or delete
-- the states first (DELETE FROM sso_login_states WHERE test_target IS NOT NULL).

CREATE TABLE sso_test_results (
    id              UUID PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    target          TEXT NOT NULL CHECK (target IN ('draft', 'live')),
    version         BIGINT NOT NULL,
    actor_id        UUID,
    status          TEXT NOT NULL CHECK (status IN ('verified', 'failed')),
    reason          TEXT CHECK (char_length(reason) <= 64),
    idp_mfa         BOOLEAN,
    result          JSONB NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX sso_test_results_org_created ON sso_test_results (organization_id, created_at DESC);

ALTER TABLE sso_login_states ADD COLUMN test_target TEXT CHECK (test_target IN ('draft', 'live'));
ALTER TABLE sso_login_states ADD COLUMN test_version BIGINT;
ALTER TABLE sso_login_states ADD COLUMN test_actor_id UUID;
