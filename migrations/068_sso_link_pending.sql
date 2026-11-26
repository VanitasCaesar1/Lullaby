-- The first-link proof of an SSO sign-in (docs/designs/enterprise-sso-scim.md §A.11, commit A13).
--
-- An SSO sign-in whose subject has no link, for an address that an existing account holds, does
-- not sign anyone in: it leaves a pending link and sends the browser to the confirm page. The
-- person proves they hold the account (an anchored passkey or authenticator app, or for a
-- non-privileged account with neither, an e-mail code); only then is the link stored and the
-- session made.
--
-- `sso_link_pending` is the row between the callback and the proof. `id_hash` is the SHA-256 of
-- the secret the callback put in the page's URL fragment, `browser_hash` that of the token in the
-- `HttpOnly` cookie (the browser that proves must be the one the IdP answered). `identity` holds
-- what the sign-in needs later and nothing else: `{"name", "groups", "external_id"}`; never the
-- address or the IdP's raw attributes. `attempts` counts failed proofs (5 and the row is
-- finished); the row lives 600 seconds. The consume is one `DELETE ... RETURNING`.
--
-- `health_step_up_proofs.method` records how a step-up proof was made (`otp`, `passkey`, `totp`;
-- NULL for a proof written before this migration or by Health's own flow). The proofs of the
-- anchored purposes (`sso_session_widen`, `sso_link_allow`, `sso_link_remove`) are minted only
-- by a passkey or the authenticator app and spent only with one of those methods recorded.
--
-- Rollback note (manual; migrations are append-only): the old code ignores both objects. Roll the
-- code back, then
--   DROP TABLE sso_link_pending;
--   ALTER TABLE health_step_up_proofs DROP COLUMN method;
-- and remove 068 from _sqlx_migrations. Pending links in flight are lost: those people sign in
-- through the IdP again.

CREATE TABLE sso_link_pending (
    id_hash TEXT PRIMARY KEY,
    browser_hash TEXT NOT NULL,
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    idp_key TEXT NOT NULL,
    subject TEXT NOT NULL,
    name_id_format TEXT,
    amr TEXT[] NOT NULL DEFAULT '{}',
    initiated TEXT NOT NULL CHECK (initiated IN ('sp', 'idp')),
    flow_id TEXT CHECK (char_length(flow_id) <= 64),
    identity JSONB NOT NULL DEFAULT '{}'::jsonb,
    otp_request_id UUID,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts INT NOT NULL DEFAULT 0,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX idx_sso_link_pending_user ON sso_link_pending (user_id);
CREATE INDEX idx_sso_link_pending_org ON sso_link_pending (organization_id);
CREATE INDEX idx_sso_link_pending_expires ON sso_link_pending (expires_at);

ALTER TABLE health_step_up_proofs ADD COLUMN method TEXT;
