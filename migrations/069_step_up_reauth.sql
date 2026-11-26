-- IdP re-authentication for the org-scoped step-ups of an SSO-bound session
-- (docs/designs/enterprise-sso-scim.md §A.5 part 4, commit A13a).
--
-- `POST /sso/reauth/start` saves a login state that is not a sign-in: it names the session that
-- asked (`reauth_session_id`) and the step-up purpose (`reauth_purpose`); the page to return to
-- is the state's `redirect_uri`. The IdP callback that consumes such a state signs nobody in:
-- it checks the IdP key, the subject and the freshness of the authentication, and leaves a
-- single-use claim for the same session to turn into a proof.
--
-- `health_step_up_proofs.sso_org_id` is the organization a bound session's proof is for. A proof
-- minted by a session bound to organization O carries O (by an anchored passkey or authenticator
-- app, or by IdP re-authentication, method `idp_reauth`); `/internal/step-up/consume` returns it
-- so backendgo can refuse a proof whose organization is not the one of the action. A proof of an
-- unbound session has NULL. (`method` came with migration 068.)
--
-- Rollback note (manual; migrations are append-only): the old code ignores both. Roll the code
-- back, then
--   ALTER TABLE sso_login_states DROP COLUMN reauth_session_id, DROP COLUMN reauth_purpose;
--   ALTER TABLE health_step_up_proofs DROP COLUMN sso_org_id;
-- and remove 069 from _sqlx_migrations. Before redeploying the old build revoke the bound
-- sessions (see 066): it would read an org-scoped proof as the person's own.

ALTER TABLE sso_login_states ADD COLUMN reauth_session_id UUID;
ALTER TABLE sso_login_states ADD COLUMN reauth_purpose TEXT CHECK (char_length(reauth_purpose) <= 64);
ALTER TABLE health_step_up_proofs ADD COLUMN sso_org_id UUID;
