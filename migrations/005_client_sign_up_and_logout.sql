-- Two per-client settings (docs/src/advanced/custom-clients.md):
--
-- passwordless_sign_up: an email code sent for this client may create the account
-- (POST /email/otp/send answers an unknown address as a known one; POST /email/otp/verify creates
-- the account). Off by default: an unknown address is still refused.
--
-- post_logout_redirect_uris: where GET /oauth/end-session (OpenID Connect RP-initiated logout)
-- may send the browser after signing out, checked like redirect_uris. Empty: the hosted
-- "Signed out" page.
--
-- Roll back by hand: ALTER TABLE oauth_clients DROP COLUMN passwordless_sign_up,
-- DROP COLUMN post_logout_redirect_uris; then delete version 5 from _sqlx_migrations.

ALTER TABLE oauth_clients
    ADD COLUMN IF NOT EXISTS passwordless_sign_up boolean DEFAULT false NOT NULL,
    ADD COLUMN IF NOT EXISTS post_logout_redirect_uris jsonb DEFAULT '[]'::jsonb NOT NULL;
