-- Migration 048: one row per reconcile of the seat pipeline (plan W4.4, W4.5).
--
-- The reconcile compares every key the tables or OpenFGA know with what OpenFGA holds and
-- queues only the keys that differ. `keys_drifted` is that count: a key the triggers missed
-- or a tuple some other writer changed. W4.5 (removing the OpenFGA branch of the token role
-- hint) waits for seven days of runs with no drift and no error, read from this table.
-- Rows older than 90 days are purged by the worker.
--
-- ROLLBACK (manual; migrations are append-only): DROP TABLE authz_reconcile_runs;

CREATE TABLE IF NOT EXISTS authz_reconcile_runs (
    id BIGSERIAL PRIMARY KEY,
    trigger TEXT NOT NULL CHECK (trigger IN ('scheduled', 'admin')),
    started_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    keys_checked BIGINT NOT NULL DEFAULT 0,
    keys_drifted BIGINT NOT NULL DEFAULT 0,
    error TEXT
);

CREATE INDEX IF NOT EXISTS authz_reconcile_runs_finished
    ON authz_reconcile_runs (finished_at DESC);
