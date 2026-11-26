-- The audit log's maintenance switch is `lullaby.audit_maintenance` (migration 106
-- read the setting under its earlier name). A session that ran
-- `SET lullaby.audit_maintenance = 'on'` (or `SET LOCAL`) may update and delete `audit_logs` rows;
-- the application never sets it. Everything else about the trigger is unchanged from 106.
--
-- Rollback note (manual; migrations are append-only): re-run the function body of 106.

CREATE OR REPLACE FUNCTION audit_logs_append_only() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
    IF COALESCE(current_setting('lullaby.audit_maintenance', true), '') = 'on' THEN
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
