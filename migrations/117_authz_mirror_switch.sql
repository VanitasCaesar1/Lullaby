-- Migration 117: the OpenFGA mirror is optional, and its queue names Lullaby's own concepts.
--
-- The triggers of migration 047 queue a dirty key in `authz_outbox` with every change to an
-- organization, a membership, a member's roles or a global role, so the OpenFGA mirror
-- (`crates/api/src/authz_sync.rs`, cargo feature `openfga`) can bring the store in line. Most
-- deployments run no OpenFGA at all, so the queue must stay empty unless the mirror is on.
--
--   authz_mirror      one row: whether the mirror is on. The triggers queue a key only while it
--                     is; `users.authz_version` is bumped either way (tokens carry it whether or
--                     not anything is mirrored). Every boot sets it from the `[openfga]`
--                     configuration (`AuthzOutboxStore::set_mirror`): switching it off empties
--                     the queue, switching it on queues every key the tables know, so the store
--                     is filled from scratch. The row starts on, so a database keeps queueing as
--                     before until the first boot after this migration decides.
--   kind names        'seat', 'org' and 'platform' become 'membership', 'organization' and
--                     'global_roles' in `authz_outbox.kind` and `authz_reconcile_drift.key_kind`.
--
-- ROLLBACK (manual; migrations are append-only): rename the kinds back, restore the CHECKs of 047
-- and 109, recreate the three authz_mark_* functions of 047, DROP TABLE authz_mirror.

CREATE TABLE IF NOT EXISTS authz_mirror (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
INSERT INTO authz_mirror (singleton, enabled) VALUES (TRUE, TRUE) ON CONFLICT DO NOTHING;

-- ── Neutral kind names ──────────────────────────────────────────────────────

ALTER TABLE authz_outbox
    DROP CONSTRAINT IF EXISTS authz_outbox_check,
    DROP CONSTRAINT IF EXISTS authz_outbox_kind_check;
UPDATE authz_outbox SET kind = CASE kind
    WHEN 'seat' THEN 'membership'
    WHEN 'org' THEN 'organization'
    WHEN 'platform' THEN 'global_roles'
    ELSE kind END;
ALTER TABLE authz_outbox
    ADD CONSTRAINT authz_outbox_kind_check
        CHECK (kind IN ('membership', 'organization', 'global_roles')),
    ADD CONSTRAINT authz_outbox_key_check CHECK (
        (kind = 'membership' AND organization_id IS NOT NULL AND user_id IS NOT NULL)
        OR (kind = 'organization' AND organization_id IS NOT NULL AND user_id IS NULL)
        OR (kind = 'global_roles' AND organization_id IS NULL AND user_id IS NOT NULL)
    );

ALTER TABLE authz_reconcile_drift DROP CONSTRAINT IF EXISTS authz_reconcile_drift_key_kind_check;
UPDATE authz_reconcile_drift SET key_kind = CASE key_kind
    WHEN 'seat' THEN 'membership'
    WHEN 'org' THEN 'organization'
    WHEN 'platform' THEN 'global_roles'
    ELSE key_kind END;
ALTER TABLE authz_reconcile_drift
    ADD CONSTRAINT authz_reconcile_drift_key_kind_check
        CHECK (key_kind IN ('membership', 'organization', 'global_roles'));

-- ── Queue only while the mirror is on ───────────────────────────────────────

CREATE OR REPLACE FUNCTION authz_mark_seat(org UUID, usr UUID) RETURNS VOID AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, organization_id, user_id)
        VALUES ('membership', org, usr)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_mark_org(org UUID) RETURNS VOID AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, organization_id)
        VALUES ('organization', org)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_mark_platform(usr UUID) RETURNS VOID AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM authz_mirror WHERE enabled) THEN
        INSERT INTO authz_outbox (kind, user_id)
        VALUES ('global_roles', usr)
        ON CONFLICT (
            kind,
            COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
            COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
        ) WHERE status = 'pending' DO NOTHING;
    END IF;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$ LANGUAGE plpgsql;
