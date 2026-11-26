-- The audit log is append-only apart from retention. Schema hardening TRE-98 (design D6),
-- 4 Nov 2026.
--
-- `audit_logs` is a SHA-256 chain (`hash = sha256(prev_hash || canonical_json(row))`, migration
-- 027), but nothing in the database stopped an UPDATE or DELETE: one stray statement rewrote
-- history and `verify_chain` only noticed later. A trigger now refuses both, with three allowances:
--
--   1. Maintenance mode: a session that ran `SET treato_auth.audit_maintenance = 'on'` (or
--      `SET LOCAL`) may do anything. Reviewed one-off scripts and tests that backdate or remove
--      rows use it; the application never sets it.
--   2. Retention: a DELETE of a row older than 364 days. The retention floor is 365 days
--      (`retention_policies`, DPDP Rule 8, data-map "log" class: never 1 to 364), so the worker's
--      `cleanup_old_audit_logs` always passes; one day of margin covers clock skew between the
--      application and the database.
--   3. The legacy details redaction: an UPDATE that changes only `details` on a row whose `hash`
--      IS NULL (rows from before the chain). `redact_legacy_audit_details` runs once at boot and
--      cannot break the chain because those rows are not in it.
--
-- A unique partial index on `prev_hash` makes a fork impossible: two rows cannot both claim the
-- same predecessor. The writer already serializes on the single `audit_chain_head` row, so this
-- only refuses a chain that something else split. The migration first checks for existing forks
-- and stops with a message if there are any, so a bad chain is looked at by a person, not
-- hidden by a failed index build.
--
-- Not covered: TRUNCATE, and a superuser who drops the trigger. The service's database role is
-- the owner today (TRE-98 audit item 1), so this stops mistakes and careless scripts, not an
-- attacker with database access; a keyed (HMAC) chain is the follow-up for that.
--
-- Rollback note (manual; migrations are append-only):
--   DROP TRIGGER audit_logs_append_only ON audit_logs;
--   DROP FUNCTION audit_logs_append_only();
--   DROP INDEX uq_audit_logs_prev_hash;
-- and remove 106 from _sqlx_migrations.

DO $$
DECLARE forks bigint;
BEGIN
    SELECT count(*) INTO forks FROM (
        SELECT prev_hash FROM audit_logs
         WHERE prev_hash IS NOT NULL
         GROUP BY prev_hash HAVING count(*) > 1
    ) f;
    IF forks > 0 THEN
        RAISE EXCEPTION 'audit_logs has % prev_hash value(s) claimed by more than one row (a forked chain); resolve before applying 106', forks;
    END IF;
END $$;

CREATE UNIQUE INDEX IF NOT EXISTS uq_audit_logs_prev_hash
    ON audit_logs (prev_hash) WHERE prev_hash IS NOT NULL;

CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF COALESCE(current_setting('treato_auth.audit_maintenance', true), '') = 'on' THEN
        -- Maintenance mode.
        IF TG_OP = 'DELETE' THEN RETURN OLD; END IF;
        RETURN NEW;
    END IF;
    IF TG_OP = 'DELETE' THEN
        -- Retention: the floor is 365 days; 364 leaves a day of clock-skew margin.
        IF OLD."timestamp" < now() - interval '364 days' THEN
            RETURN OLD;
        END IF;
        RAISE EXCEPTION 'audit_logs rows cannot be deleted before they are 365 days old'
            USING ERRCODE = 'check_violation';
    END IF;
    -- UPDATE: only `details`, only on a row from before the chain.
    IF OLD.hash IS NULL AND (to_jsonb(NEW) - 'details') = (to_jsonb(OLD) - 'details') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'audit_logs rows cannot be updated'
        USING ERRCODE = 'check_violation';
END
$$;

DROP TRIGGER IF EXISTS audit_logs_append_only ON audit_logs;
CREATE TRIGGER audit_logs_append_only
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW EXECUTE FUNCTION audit_logs_append_only();
