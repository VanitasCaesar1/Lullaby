-- Whether the hosted sign-in page offers "Sign in with SSO" (docs/src/advanced/branding.md,
-- "What the sign-in page offers"): NULL is automatic (shown when an active organization has single
-- sign-on configured), true always, false never.
--
-- Roll back by hand: ALTER TABLE sign_in_experience DROP COLUMN show_sso_button; then delete
-- version 6 from _sqlx_migrations.

ALTER TABLE sign_in_experience ADD COLUMN IF NOT EXISTS show_sso_button boolean;
