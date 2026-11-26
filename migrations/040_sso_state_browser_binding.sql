-- SSO login CSRF (Phase 4 item 7). An SSO sign-in is bound to the browser that started it:
-- `GET /sso/:org_slug/login` sets a random `treato_sso_bind` cookie and stores its SHA-256 (hex)
-- in `sso_login_states.browser_token_hash`; the SAML ACS and the OIDC callback refuse a state
-- whose cookie hash does not match. NULL for rows written before this migration, which the
-- callbacks refuse (states live ten minutes).
--
-- Rollback note: `ALTER TABLE sso_login_states DROP COLUMN browser_token_hash;` undoes this
-- migration. Roll the code back first: newer code writes and reads the column, and older code
-- ignores it, so it is the older code that stops checking the binding. Dropping the column loses
-- only the hashes of sign-ins in flight; users simply start again.

ALTER TABLE sso_login_states ADD COLUMN IF NOT EXISTS browser_token_hash TEXT;
