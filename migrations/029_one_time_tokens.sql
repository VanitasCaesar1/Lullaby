-- One-time tokens: passwordless email sign-in by link (docs/PLAN.md Phase 4 item 5,
-- docs/LOGTO_GAP.md section 1 `one_time_tokens`, section 2 item 8).
--
-- A magic-link token is 256 random bits, shown once in the emailed link. Only its SHA-256
-- (hex) is stored, so a database read cannot sign anyone in. A token is single use:
-- `consumed_at` is set by one atomic `UPDATE ... WHERE consumed_at IS NULL AND expires_at > NOW()`.
--
--   purpose  sign_in: the email belongs to an account when the link was sent
--            sign_up: no account existed; the link creates one (only when sign-up with email is on)
--   email    lower-cased address the link was sent to
--   request_ip_hash  hash of the requesting IP for abuse review; never the raw address
--
-- The `(email, created_at)` index serves the per-email count over a time window.
--
-- Rollback note: `DROP TABLE one_time_tokens;` undoes this migration. Outstanding links stop
-- working (the verify endpoint answers 401 invalid_or_expired_link); roll the code back first
-- or POST /magic-link/send returns 500. The `magic_link` flag inside sign_in_experience.sign_in
-- needs no rollback: older code ignores the unknown JSON key.

CREATE TABLE IF NOT EXISTS one_time_tokens (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL,
    purpose TEXT NOT NULL CHECK (purpose IN ('sign_in', 'sign_up')),
    client_id TEXT,
    app_source TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ,
    request_ip_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_one_time_tokens_email_created
    ON one_time_tokens (email, created_at);
