-- Webhooks per organization (docs/designs/org-webhooks.md, parent: docs/PARITY_PLAN.md item 3).
--
-- webhooks
--   organization_id        NULL is a platform webhook, exactly as before. Set: the organization's
--                          own endpoint. It hears only audit rows that name this organization or
--                          a descendant of it, and only the keys of `organization_hook_keys()`.
--                          ON DELETE CASCADE: deleting the organization deletes its hooks.
--   suspended_at/_by       A sticky stop: set by a platform administrator (`suspended_by` is the
--                          admin's user id) or by the delivery worker after fifty failed
--                          deliveries in a row (`suspended_by = 'system'`). Enqueue, claim and the
--                          test route skip a suspended hook; an organization cannot clear it.
--   consecutive_failures   Deliveries that failed for good since the last delivered one (an
--                          organization's hooks only). Reset by a delivered one and on unsuspend.
-- webhook_deliveries
--   leased_until           While a worker holds a delivery (claim to recorded attempt): an
--                          organization's hook has at most one delivery in flight.
--
-- Rollback note (nothing outside this feature reads these columns; roll the code back first, and
-- delete the organization hooks, which a platform-only build would otherwise treat as platform
-- hooks that receive every event):
--   DELETE FROM webhooks WHERE organization_id IS NOT NULL;
--   DROP INDEX idx_webhooks_organization;
--   ALTER TABLE webhooks DROP CONSTRAINT webhooks_suspension_pair;
--   ALTER TABLE webhooks DROP COLUMN organization_id, DROP COLUMN suspended_at,
--       DROP COLUMN suspended_by, DROP COLUMN consecutive_failures;
--   ALTER TABLE webhook_deliveries DROP COLUMN leased_until;
-- and remove 108 from _sqlx_migrations.

ALTER TABLE webhooks
    ADD COLUMN organization_id UUID NULL REFERENCES organizations(id) ON DELETE CASCADE,
    ADD COLUMN suspended_at TIMESTAMPTZ NULL,
    ADD COLUMN suspended_by TEXT NULL,
    ADD COLUMN consecutive_failures INTEGER NOT NULL DEFAULT 0;

ALTER TABLE webhooks
    ADD CONSTRAINT webhooks_suspension_pair CHECK ((suspended_at IS NULL) = (suspended_by IS NULL));

CREATE INDEX idx_webhooks_organization ON webhooks (organization_id)
    WHERE organization_id IS NOT NULL;

ALTER TABLE webhook_deliveries
    ADD COLUMN leased_until TIMESTAMPTZ NULL;
