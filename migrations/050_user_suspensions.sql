-- Migration 050: why an account is suspended (Wave 2, "Users, end to end").
--
-- "Ban" is not a second state: a suspended account is already refused everywhere (login, refresh,
-- bearer routes, token exchange) and its sessions and tokens are revoked. What was missing is the
-- reason, who set it and when, so the console can show it and a later administrator can judge
-- whether to lift it. One row per currently suspended user; reactivating deletes the row.
--
-- ROLLBACK (manual; migrations are append-only): DROP TABLE user_suspensions;

CREATE TABLE IF NOT EXISTS user_suspensions (
    user_id UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    reason  TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 500),
    set_by  UUID,
    set_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
