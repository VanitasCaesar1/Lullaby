-- Enterprise SSO phase C, C7: which Treato sessions each IdP identity has, for single logout.
--
-- A SAML LogoutRequest names a person by NameID. Treato's sessions do not remember it: the
-- NameID is only in the assertion. One row here is "this user signed in to this organization as
-- this IdP identity", written when the sign-in's session is created. `name_id_hash` is a keyed
-- hash (HMAC of PROTECTION_KEY, 64 bits) of the NameID, never the NameID, so a database reader
-- learns no more than `organization_members.sso_identity` already shows them.
--
-- There is deliberately NO foreign key to `sessions`: the hosted web session lives 24 hours and
-- is hard-deleted by the retention worker, while the app sessions made from its handoff live up
-- to 90 days and are the ones a logout must end. The row has its own `expires_at` (the longest
-- session lifetime plus a day, extended by each new sign-in), is deleted by a logout, by the
-- user's or the organization's deletion (cascade), by erasure (the user row is only tombstoned)
-- and by the retention worker's expired-sessions step.
--
-- Rotating or losing PROTECTION_KEY orphans every row: a logout then finds nothing and ends no
-- session made before the change.
--
-- Rollback note (manual): roll the code back, then DROP TABLE IF EXISTS sso_idp_sessions; and
-- remove 089 from _sqlx_migrations. A logout then ends nothing.

CREATE TABLE IF NOT EXISTS sso_idp_sessions (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id         UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name_id_hash    TEXT NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    UNIQUE (organization_id, user_id, name_id_hash)
);
CREATE INDEX IF NOT EXISTS idx_sso_idp_sessions_lookup ON sso_idp_sessions (organization_id, name_id_hash);
CREATE INDEX IF NOT EXISTS idx_sso_idp_sessions_expiry ON sso_idp_sessions (expires_at);
