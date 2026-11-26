-- Migration 049: per-user metadata (Wave 2, "Users, end to end").
--
-- Two JSON objects per user, kept beside `users` so the 29-column `users` row and its reads stay
-- as they are:
--   public_metadata   readable by apps: it may be copied into a token under `treato.public_metadata`
--                     (docs/USER_METADATA.md). Set by an administrator only.
--   private_metadata  server only. Nothing outside the admin API reads it: no token claim, no
--                     userinfo, no account page, no webhook. It exists for staff notes and flags.
-- Size limits are enforced by the API (public 1 KiB, private 4 KiB of JSON text); the database only
-- guarantees that both are objects. Rows are erased with the account (ERASED_TABLES).
--
-- ROLLBACK (manual; migrations are append-only): DROP TABLE user_metadata;

CREATE TABLE IF NOT EXISTS user_metadata (
    user_id          UUID PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    public_metadata  JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(public_metadata) = 'object'),
    private_metadata JSONB NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(private_metadata) = 'object'),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by       UUID
);
