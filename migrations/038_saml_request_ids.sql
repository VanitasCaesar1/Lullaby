-- SAML on samael (Phase 4 item 7). An SP-initiated sign-in remembers the ID of the AuthnRequest
-- it sent, so the ACS can require the response's InResponseTo to be exactly that ID.
-- `sso_login_states.request_id` holds it next to the RelayState row that already binds the
-- browser round trip. NULL for OIDC states and for rows written before this migration.
--
-- Rollback note: `ALTER TABLE sso_login_states DROP COLUMN request_id;` undoes this migration.
-- Roll the code back first: newer code writes and reads the column. Dropping it loses only the
-- request IDs of sign-ins in flight (states live ten minutes); users simply start again.

ALTER TABLE sso_login_states ADD COLUMN IF NOT EXISTS request_id TEXT;
