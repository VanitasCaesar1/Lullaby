-- Session assurance and SSO binding (docs/designs/enterprise-sso-scim.md §A.2, §A.5; commit A4).
--
-- Every session records how it was signed in in the columns migration 060 added
-- (`auth_amr`, `auth_acr`, `auth_time`); they are reused, not duplicated. An authorization code
-- carries the assurance of the session it was minted for, so the session `/token` creates from
-- it, and every token refreshed from that session, keeps `amr`, `acr` and `auth_time`.
-- `sso_org_id` names the organization an SSO-bound session (and the codes it mints) acts in;
-- NULL everywhere until SSO sign-in sets it (commit A8). `org_cap_at` and `org_idle_secs` are
-- read by phase B's session cap and are NULL until then.
--
-- Rollback note: before redeploying an older build, revoke SSO-bound sessions (the old build
-- ignores `sso_org_id` and would give them full claims):
--   UPDATE sessions SET is_revoked = TRUE WHERE sso_org_id IS NOT NULL AND NOT is_revoked;
-- then roll the code back (old code ignores the columns), then
--   DROP INDEX IF EXISTS idx_sessions_sso_org_user;
--   ALTER TABLE sessions DROP COLUMN sso_org_id, DROP COLUMN org_cap_at, DROP COLUMN org_idle_secs;
--   ALTER TABLE authorization_codes DROP COLUMN amr, DROP COLUMN acr, DROP COLUMN auth_time,
--       DROP COLUMN sso_org_id;

ALTER TABLE authorization_codes
    ADD COLUMN amr TEXT[] NOT NULL DEFAULT '{}',
    ADD COLUMN acr TEXT,
    ADD COLUMN auth_time TIMESTAMPTZ,
    ADD COLUMN sso_org_id UUID;

ALTER TABLE sessions
    ADD COLUMN sso_org_id UUID,
    ADD COLUMN org_cap_at TIMESTAMPTZ,
    ADD COLUMN org_idle_secs INT;

CREATE INDEX idx_sessions_sso_org_user ON sessions (sso_org_id, user_id)
    WHERE sso_org_id IS NOT NULL;
