-- Step-up review N2 (3 Nov 2026): a recovery that proves only a code to the phone and a code to
-- the inbox (no backup code) does not remove the account's passkeys, authenticator app and backup
-- codes at once. The password is reset, and the removal waits 72 hours, as Google and GitHub wait,
-- while the owner is told on every channel and can cancel.
--
-- `recovery_factor_holds`: one row per hold. At most one is active (not cancelled, not executed)
-- per user. `execute_after` is when the factors may be removed; a worker removes them in one
-- transaction and sets `executed_at`. A passkey or authenticator sign-in, or the cancel action,
-- sets `cancelled_at`.
--
-- `recovery_cancel_tokens`: the "this was not me" links sent when a recovery starts, when its
-- first rung is proven and when the hold is placed. Only the SHA-256 of a token is stored. One
-- token cancels every open recovery attempt and the active hold of its user.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads the tables; an unexecuted hold then simply never removes anything), then
--   DROP TABLE IF EXISTS recovery_cancel_tokens;
--   DROP TABLE IF EXISTS recovery_factor_holds;
-- and remove 101 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS recovery_factor_holds (
    id            UUID PRIMARY KEY,
    user_id       UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    execute_after TIMESTAMPTZ NOT NULL,
    cancelled_at  TIMESTAMPTZ,
    cancel_reason TEXT,
    executed_at   TIMESTAMPTZ
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_recovery_factor_holds_active
    ON recovery_factor_holds (user_id) WHERE cancelled_at IS NULL AND executed_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_recovery_factor_holds_due
    ON recovery_factor_holds (execute_after) WHERE cancelled_at IS NULL AND executed_at IS NULL;

CREATE TABLE IF NOT EXISTS recovery_cancel_tokens (
    token_hash TEXT PRIMARY KEY,
    user_id    UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_recovery_cancel_tokens_user ON recovery_cancel_tokens (user_id);
