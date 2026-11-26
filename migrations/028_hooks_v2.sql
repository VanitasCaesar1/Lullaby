-- Hooks v2 (docs/PLAN.md Phase 4 item 4, part B; docs/LOGTO_GAP.md section 1 row `hooks`).
--
-- What changes
--   webhooks            events (JSONB array of wire names such as 'User.Created'; empty = all) and
--                       enabled exist since 002; they are re-declared with IF NOT EXISTS so the
--                       migration is self-describing. New: include_pii (default FALSE: payloads
--                       carry no names, IPs or user agents, and metadata is scrubbed of emails and
--                       phone numbers) and updated_at. `secret` stays as it is (plaintext until
--                       the secrets-vault item) but the API never returns it after creation.
--                       `max_retries` and `timeout_secs` are no longer read: retries follow the
--                       fixed schedule 1m, 5m, 30m, 2h, 6h, 24h and the attempt timeout is 10 s.
--   webhook_deliveries  The delivery queue. + next_attempt_at (the worker takes rows with
--                       status = 'pending' and next_attempt_at <= now(), FOR UPDATE SKIP LOCKED,
--                       and pushes next_attempt_at forward as a lease while it delivers),
--                       last_attempt_at, last_error, audit_id (the audit row that fired the event)
--                       and replay_of (the delivery an admin replayed). status is now one of
--                       'pending' | 'delivered' | 'failed'. `attempts` counts attempts made;
--                       `response_body` keeps at most 1 KB; `payload` is the exact JSON body.
--
-- Legacy data
--   The pre-026 admin API stored subscriptions as snake_case names ('user.login'). Those names
--   are gone, and a row left in place would silently become "all events", so every webhook that
--   listed events is disabled and its list cleared; recreate it with the new names. (The
--   pre-026 INSERT never filled `created_by`, which is NOT NULL, so no such row should exist.)
--   Pending delivery rows from before the queue existed are marked failed.
--
-- Rollback note (roll the code back first; nothing outside this feature reads these objects):
--   DROP INDEX idx_webhook_deliveries_due, idx_webhook_deliveries_hook_page;
--   ALTER TABLE webhook_deliveries DROP CONSTRAINT webhook_deliveries_status_check,
--       DROP COLUMN next_attempt_at, DROP COLUMN last_attempt_at, DROP COLUMN last_error,
--       DROP COLUMN audit_id, DROP COLUMN replay_of;
--   ALTER TABLE webhooks DROP COLUMN include_pii, DROP COLUMN updated_at;
--   (the legacy-data UPDATEs below are not reversible; they only touched rows that could not work.)

ALTER TABLE webhooks
    ADD COLUMN IF NOT EXISTS events JSONB NOT NULL DEFAULT '[]',
    ADD COLUMN IF NOT EXISTS enabled BOOLEAN NOT NULL DEFAULT TRUE,
    ADD COLUMN IF NOT EXISTS include_pii BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW();

UPDATE webhooks SET enabled = FALSE, events = '[]'::jsonb WHERE events <> '[]'::jsonb;

ALTER TABLE webhook_deliveries
    ADD COLUMN IF NOT EXISTS next_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_attempt_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS last_error TEXT,
    ADD COLUMN IF NOT EXISTS audit_id UUID,
    ADD COLUMN IF NOT EXISTS replay_of UUID;

UPDATE webhook_deliveries
   SET status = 'failed', last_error = 'created before hooks v2; never delivered'
 WHERE status = 'pending' AND next_attempt_at IS NULL;

ALTER TABLE webhook_deliveries
    ADD CONSTRAINT webhook_deliveries_status_check CHECK (status IN ('pending', 'delivered', 'failed'));

-- The worker's scan.
CREATE INDEX idx_webhook_deliveries_due ON webhook_deliveries (next_attempt_at)
    WHERE status = 'pending';
-- Keyset pagination of GET /admin/webhooks/:id/deliveries.
CREATE INDEX idx_webhook_deliveries_hook_page
    ON webhook_deliveries (webhook_id, created_at DESC, id DESC);
