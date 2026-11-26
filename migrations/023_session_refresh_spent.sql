-- Spent classic refresh-token hashes.
--
-- `sessions.refresh_token_hash` is overwritten in place on rotation, so a
-- replayed old token used to look like an unknown token. Recording each spent
-- hash lets `SessionStore::rotate_refresh` distinguish "never existed" from
-- "already rotated" and revoke the whole token family on reuse.
-- Rows are removed with their session (ON DELETE CASCADE).

CREATE TABLE IF NOT EXISTS session_refresh_spent (
    token_hash TEXT PRIMARY KEY,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    family_id UUID NULL,
    spent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_session_refresh_spent_session
    ON session_refresh_spent (session_id);
