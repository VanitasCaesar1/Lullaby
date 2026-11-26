-- Migration 109: what each reconcile found, key by key (plan W4.4).
--
-- Until now a reconcile recorded only how many keys differed, then queued them, and the worker
-- converged OpenFGA to Treato ID's tables, deleting what the tables lack. A run can now be
-- report-only (`AUTHZ_RECONCILE_APPLY` off, or an admin dry run), so an operator reads what turning
-- the writer on would remove before it does.
--
-- authz_reconcile_runs gains:
--   mode             'apply' (drifted keys were queued; every run before this migration),
--                    'report' (the writer's own run with apply off: nothing queued) or
--                    'dry_run' (an admin run that reads OpenFGA and writes nothing, writer off or on)
--   tuples_to_write / tuples_to_delete   totals over every drifted key, not only the stored ones
--   by_relation      {"<label>": {"write": n, "delete": n}} over every drifted key; the label is
--                    the object type and relation ("clinic#owner"), or the object itself for the
--                    platform ("platform:treato#doctor")
--
-- authz_reconcile_drift holds the tuples of the first 500 drifted keys of a run, one row per tuple
-- (the cap is in code; the run row carries the true totals). Identifiers only: user and
-- organization ids and tuple strings; no names, emails or phone numbers. It is removed with its
-- run (ON DELETE CASCADE), so the 90-day purge of authz_reconcile_runs purges it too.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP TABLE authz_reconcile_drift;
--   ALTER TABLE authz_reconcile_runs DROP COLUMN mode, DROP COLUMN tuples_to_write,
--       DROP COLUMN tuples_to_delete, DROP COLUMN by_relation;

ALTER TABLE authz_reconcile_runs
    ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'apply'
        CHECK (mode IN ('apply', 'report', 'dry_run')),
    ADD COLUMN IF NOT EXISTS tuples_to_write BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS tuples_to_delete BIGINT NOT NULL DEFAULT 0,
    ADD COLUMN IF NOT EXISTS by_relation JSONB NOT NULL DEFAULT '{}'::jsonb;

CREATE TABLE IF NOT EXISTS authz_reconcile_drift (
    id BIGSERIAL PRIMARY KEY,
    run_id BIGINT NOT NULL REFERENCES authz_reconcile_runs (id) ON DELETE CASCADE,
    key_kind TEXT NOT NULL CHECK (key_kind IN ('seat', 'org', 'platform')),
    organization_id UUID,
    user_id UUID,
    action TEXT NOT NULL CHECK (action IN ('write', 'delete')),
    relation TEXT NOT NULL,
    object TEXT NOT NULL,
    tuple_user TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS authz_reconcile_drift_run
    ON authz_reconcile_drift (run_id, id);
