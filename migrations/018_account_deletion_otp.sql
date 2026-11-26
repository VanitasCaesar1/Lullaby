-- Short-lived, single-use SMS proofs for scoped account deletion controls.
CREATE TABLE account_deletion_otp_challenges (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id UUID NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    scope TEXT NOT NULL CHECK (scope IN ('health', 'account')),
    action TEXT NOT NULL CHECK (action IN ('request', 'cancel')),
    phone_e164 TEXT NOT NULL,
    phone_hash TEXT NOT NULL,
    idempotency_key_hash TEXT NOT NULL,
    provider_request_id TEXT UNIQUE,
    delivery_state TEXT NOT NULL CHECK (delivery_state IN ('sending', 'sent', 'failed')),
    attempt_count SMALLINT NOT NULL DEFAULT 0 CHECK (attempt_count BETWEEN 0 AND 5),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    verified_at TIMESTAMPTZ,
    proof_hash TEXT UNIQUE,
    proof_expires_at TIMESTAMPTZ,
    proof_used_at TIMESTAMPTZ,
    UNIQUE (user_id, idempotency_key_hash),
    CHECK ((proof_hash IS NULL) = (proof_expires_at IS NULL))
);

CREATE INDEX idx_account_deletion_otp_subject
    ON account_deletion_otp_challenges (user_id, session_id, scope, action, created_at DESC);
CREATE INDEX idx_account_deletion_otp_phone_window
    ON account_deletion_otp_challenges (phone_hash, created_at DESC);
