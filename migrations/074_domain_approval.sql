-- A verified domain governs only once an owner approves it (docs/designs/enterprise-sso-scim.md,
-- Phase B, commit B3b).
--
-- Until now `domain_verifications.verified` was enough for a domain to route sign-ins to the
-- organization's SSO, apply its policy, auto-join its people and refuse Health's email code. Whoever
-- can add a domain and place a DNS record could therefore capture an address space. From B3b a
-- verified row governs only when `approved_at` is set (by an owner, or, for an organization that has
-- not started enterprise SSO, by the verification itself: QB1), and `enforced` says whether
-- `settings.enforce_sso` applies to the domain (B3c).
--
-- Every row verified before this migration is approved and enforced: nothing that governs today
-- stops governing. `approved_by` is NULL for them, and for a row approved by the verification itself.
-- `organization_jit_domains.verified` is not touched: auto-join also requires the approved row.
--
-- Rollback note (manual; migrations are append-only): roll the code back first. The old code ignores
-- the columns:
--   ALTER TABLE domain_verifications DROP COLUMN approved_at, DROP COLUMN approved_by,
--     DROP COLUMN enforced;
-- and remove 074 from _sqlx_migrations.

ALTER TABLE domain_verifications
    ADD COLUMN approved_at TIMESTAMPTZ,
    ADD COLUMN approved_by UUID,
    ADD COLUMN enforced BOOLEAN NOT NULL DEFAULT FALSE;

UPDATE domain_verifications
   SET approved_at = COALESCE(verified_at, NOW()),
       enforced = TRUE
 WHERE verified;
