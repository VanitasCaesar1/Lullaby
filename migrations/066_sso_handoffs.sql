-- SSO ends in a one-time handoff, not an authorization code (docs/designs/enterprise-sso-scim.md
-- §A.1, commit A8).
--
-- `sso_handoffs` holds what a finished SSO sign-in leaves for the browser to pick up: the hash of
-- a secret the callback put in the page's URL fragment, the hash of a token it put in an
-- `HttpOnly` cookie (the browser that finishes must be the one that started), the session the
-- sign-in made, and a 60 second expiry. The consume is one `DELETE ... RETURNING`. Deleting the
-- session deletes its handoff. `initiated` says who began the sign-in: `sp` (this service
-- redirected to the IdP) or `idp` (an unsolicited response); `flow_id` is the hosted page's own
-- id for the sign-in it started (`sp` only).
--
-- `sso_login_states.flow_id` carries that id from `POST /sso/:slug/start` to the callback.
--
-- Deploy step (revocation of the sessions the old SSO path made). Before this commit an SSO
-- sign-in created an ordinary, unbound session and an authorization code, so the sessions it
-- left are not bound to the organization and would keep full claims. They cannot be told apart
-- reliably: the codes are gone and an app session carries the app's own client id. So this
-- migration revokes every live session with `client_id = 'treato-sso'` and every live session of
-- every user with a membership whose `last_sso_login` is set. That is broader than needed and
-- safe: the affected people sign in again.
--
-- Rollback note (manual; migrations are append-only): the old build ignores `sso_handoffs` and
-- `flow_id`, but it does not know `sessions.sso_org_id` either, so before redeploying it revoke
-- every bound session or it would give them full claims:
--   UPDATE sessions SET is_revoked = TRUE WHERE sso_org_id IS NOT NULL AND NOT is_revoked;
-- then roll the code back, then
--   DROP TABLE sso_handoffs;
--   ALTER TABLE sso_login_states DROP COLUMN flow_id;
-- and remove 066 from _sqlx_migrations. The revocation above cannot be undone: those people
-- sign in again.

CREATE TABLE sso_handoffs (
    handoff_hash TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    initiated TEXT NOT NULL CHECK (initiated IN ('sp', 'idp')),
    flow_id TEXT,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_sso_handoffs_session ON sso_handoffs (session_id);

ALTER TABLE sso_login_states
    ADD COLUMN flow_id TEXT CHECK (char_length(flow_id) <= 64);

UPDATE sessions
   SET is_revoked = TRUE
 WHERE NOT is_revoked
   AND (client_id = 'treato-sso'
        OR user_id IN (SELECT user_id FROM organization_members WHERE last_sso_login IS NOT NULL));
