-- Wave 4 (tokens and developers), E3a: log streams.
--
-- A log stream sends the audit log to a customer's Datadog, Splunk HEC or HTTPS endpoint. One
-- pull worker walks audit rows in (timestamp, id) order after a checkpoint kept per stream
-- (cursor_timestamp, cursor_id), so a stalled sink costs one row here and no queue. The cursor is
-- compare-and-swapped on success; the lease keeps two instances from sending one batch twice.
--
-- `secret` is the sealed (SecretBox, AAD `log_stream_secret:<id>`) API key, HEC token or the
-- HMAC key of the `https` sink; it is never returned. `status = 'disabled'` is the only off
-- switch. A new stream starts at the audit chain head (set by the store at creation), not at the
-- beginning of history.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads this table; streams stop sending), then
--   DROP TABLE IF EXISTS log_streams;
-- and remove 082 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS log_streams (
    id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    kind                 TEXT NOT NULL CHECK (kind IN ('datadog', 'splunk_hec', 'https')),
    name                 TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    endpoint             TEXT NOT NULL,      -- datadog: the site; splunk_hec and https: the URL
    secret               TEXT NOT NULL,      -- sealed (SecretBox): API key, HEC token, or the HMAC key
    settings             JSONB NOT NULL DEFAULT '{}',  -- splunk_hec: {index, sourcetype}
    key_prefixes         TEXT[] NOT NULL DEFAULT '{}',
    status               TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'failing', 'disabled')),
    cursor_timestamp     TIMESTAMPTZ NOT NULL,
    cursor_id            UUID NOT NULL,
    lease_until          TIMESTAMPTZ,
    next_attempt_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_success_at      TIMESTAMPTZ,
    last_error           TEXT CHECK (char_length(last_error) <= 500),
    created_by           UUID NOT NULL,
    created_at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at           TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- The worker's "what is due" scan.
CREATE INDEX IF NOT EXISTS idx_log_streams_due ON log_streams (next_attempt_at)
    WHERE status <> 'disabled';
