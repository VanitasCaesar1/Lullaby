-- Migration 047: seat pipeline to OpenFGA (plan W4.1, docs/designs/identity-authorization-program.md §7.3).
--
-- Treato ID is the only writer of organization seats, organization parent links and platform
-- roles in OpenFGA. Every change to the four tables below marks the affected key "dirty" in
-- `authz_outbox`, in the same transaction as the change, through triggers: no code path (store
-- functions, invitations, JIT, cascades from an account deletion, a hand-run SQL fix) can change
-- a seat without the store following. The worker (`crates/api/src/authz_sync.rs`) recomputes
-- the desired tuples for a dirty key from these tables and writes the difference, so ordering,
-- repeats and role changes resolve to the current state.
--
--   authz_outbox      one row per dirty key: kind 'seat' (organization_id + user_id), 'org'
--                     (organization_id: its platform and parent links) or 'platform' (user_id:
--                     its platform roles). At most one pending row per key (partial unique
--                     index); the worker moves a row to 'processing' when it claims it, so a
--                     change made while it works queues a fresh pending row.
--   users.authz_version  bumped with every seat or platform-role change of that user; carried
--                     in the token so a gateway can tell a token minted before the change.
--   roles 'billing'   clinic template role that maps to the OpenFGA `biller` relation.
--
-- Nothing is written to OpenFGA until AUTHZ_WRITER_ENABLED=true; rows wait, one per key.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP TRIGGER authz_dirty_member ON organization_members;
--   DROP TRIGGER authz_dirty_member_role ON organization_member_roles;
--   DROP TRIGGER authz_dirty_org ON organizations;
--   DROP TRIGGER authz_dirty_global_role ON user_global_roles;
--   DROP FUNCTION authz_mark_seat(uuid, uuid), authz_mark_org(uuid), authz_mark_platform(uuid),
--     authz_member_changed(), authz_member_role_changed(), authz_org_changed(),
--     authz_global_role_changed();
--   DROP TABLE authz_outbox; ALTER TABLE users DROP COLUMN authz_version;
--   DELETE FROM roles WHERE name = 'billing' AND org_type = 'clinic';

CREATE TABLE IF NOT EXISTS authz_outbox (
    id BIGSERIAL PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('seat', 'org', 'platform')),
    organization_id UUID,
    user_id UUID,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'applied', 'failed')),
    attempts INT NOT NULL DEFAULT 0,
    last_error TEXT,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_attempt_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    applied_at TIMESTAMPTZ,
    CHECK (
        (kind = 'seat' AND organization_id IS NOT NULL AND user_id IS NOT NULL)
        OR (kind = 'org' AND organization_id IS NOT NULL AND user_id IS NULL)
        OR (kind = 'platform' AND organization_id IS NULL AND user_id IS NOT NULL)
    )
);

-- One pending row per key: repeated changes before the worker runs collapse into one.
CREATE UNIQUE INDEX IF NOT EXISTS authz_outbox_one_pending
    ON authz_outbox (
        kind,
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
    )
    WHERE status = 'pending';

CREATE INDEX IF NOT EXISTS authz_outbox_due
    ON authz_outbox (next_attempt_at)
    WHERE status IN ('pending', 'processing');

ALTER TABLE users ADD COLUMN IF NOT EXISTS authz_version BIGINT NOT NULL DEFAULT 0;

INSERT INTO roles (id, name, display_name, description, org_type, is_default, is_system)
SELECT gen_random_uuid(), 'billing', 'Billing', 'Sees and collects clinic bills', 'clinic', FALSE, TRUE
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'billing' AND org_type = 'clinic');

-- ── Mark a key dirty ────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION authz_mark_seat(org UUID, usr UUID) RETURNS VOID AS $$
BEGIN
    INSERT INTO authz_outbox (kind, organization_id, user_id)
    VALUES ('seat', org, usr)
    ON CONFLICT (
        kind,
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
    ) WHERE status = 'pending' DO NOTHING;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_mark_org(org UUID) RETURNS VOID AS $$
BEGIN
    INSERT INTO authz_outbox (kind, organization_id)
    VALUES ('org', org)
    ON CONFLICT (
        kind,
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
    ) WHERE status = 'pending' DO NOTHING;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_mark_platform(usr UUID) RETURNS VOID AS $$
BEGIN
    INSERT INTO authz_outbox (kind, user_id)
    VALUES ('platform', usr)
    ON CONFLICT (
        kind,
        COALESCE(organization_id, '00000000-0000-0000-0000-000000000000'::uuid),
        COALESCE(user_id, '00000000-0000-0000-0000-000000000000'::uuid)
    ) WHERE status = 'pending' DO NOTHING;
    UPDATE users SET authz_version = authz_version + 1 WHERE id = usr;
END;
$$ LANGUAGE plpgsql;

-- ── Triggers ────────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION authz_member_changed() RETURNS TRIGGER AS $$
BEGIN
    -- Only what decides the seat: an SSO sign-in rewrites last_sso_login on every sign-in and
    -- must not churn tokens or the queue.
    IF TG_OP = 'UPDATE'
        AND NEW.organization_id = OLD.organization_id
        AND NEW.user_id = OLD.user_id
        AND NEW.role IS NOT DISTINCT FROM OLD.role
        AND NEW.roles IS NOT DISTINCT FROM OLD.roles
        AND NEW.status IS NOT DISTINCT FROM OLD.status
    THEN
        RETURN NULL;
    END IF;
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_seat(OLD.organization_id, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE')
        AND (TG_OP = 'INSERT' OR NEW.organization_id <> OLD.organization_id OR NEW.user_id <> OLD.user_id)
    THEN
        PERFORM authz_mark_seat(NEW.organization_id, NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_member_role_changed() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_seat(OLD.organization_id, OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        PERFORM authz_mark_seat(NEW.organization_id, NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

-- An organization's own links (platform, parent, enterprise) follow kind, parent and status;
-- a status change also changes every member's seat (only active organizations grant seats).
CREATE OR REPLACE FUNCTION authz_org_changed() RETURNS TRIGGER AS $$
DECLARE
    m RECORD;
BEGIN
    IF TG_OP = 'DELETE' THEN
        PERFORM authz_mark_org(OLD.id);
        RETURN NULL;
    END IF;
    IF TG_OP = 'INSERT'
        OR NEW.kind IS DISTINCT FROM OLD.kind
        OR NEW.parent_id IS DISTINCT FROM OLD.parent_id
        OR NEW.status IS DISTINCT FROM OLD.status
    THEN
        PERFORM authz_mark_org(NEW.id);
    END IF;
    IF TG_OP = 'UPDATE'
        AND (NEW.status IS DISTINCT FROM OLD.status OR NEW.kind IS DISTINCT FROM OLD.kind)
    THEN
        FOR m IN SELECT user_id FROM organization_members WHERE organization_id = NEW.id LOOP
            PERFORM authz_mark_seat(NEW.id, m.user_id);
        END LOOP;
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

CREATE OR REPLACE FUNCTION authz_global_role_changed() RETURNS TRIGGER AS $$
BEGIN
    IF TG_OP IN ('UPDATE', 'DELETE') THEN
        PERFORM authz_mark_platform(OLD.user_id);
    END IF;
    IF TG_OP IN ('INSERT', 'UPDATE') THEN
        PERFORM authz_mark_platform(NEW.user_id);
    END IF;
    RETURN NULL;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS authz_dirty_member ON organization_members;
CREATE TRIGGER authz_dirty_member
    AFTER INSERT OR UPDATE OR DELETE ON organization_members
    FOR EACH ROW EXECUTE FUNCTION authz_member_changed();

DROP TRIGGER IF EXISTS authz_dirty_member_role ON organization_member_roles;
CREATE TRIGGER authz_dirty_member_role
    AFTER INSERT OR UPDATE OR DELETE ON organization_member_roles
    FOR EACH ROW EXECUTE FUNCTION authz_member_role_changed();

DROP TRIGGER IF EXISTS authz_dirty_org ON organizations;
CREATE TRIGGER authz_dirty_org
    AFTER INSERT OR UPDATE OR DELETE ON organizations
    FOR EACH ROW EXECUTE FUNCTION authz_org_changed();

DROP TRIGGER IF EXISTS authz_dirty_global_role ON user_global_roles;
CREATE TRIGGER authz_dirty_global_role
    AFTER INSERT OR UPDATE OR DELETE ON user_global_roles
    FOR EACH ROW EXECUTE FUNCTION authz_global_role_changed();
