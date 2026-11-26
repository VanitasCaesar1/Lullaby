-- Migration 015: Social login (Google + Sign in with Apple)
--
-- Links a Treato account to an external OAuth/OIDC identity, keyed on the
-- provider's stable `sub` claim (provider_user_id). Email is cached but is NOT
-- the link key — it can change or be an Apple Hide-My-Email relay address.
--
-- NOTE: migration 011_social_login.sql is an applied empty placeholder; the
-- schema lands here (015) to avoid a sqlx migration checksum mismatch.

CREATE TABLE social_accounts (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,

    -- 'google' | 'apple'
    provider TEXT NOT NULL,

    -- The provider's stable subject (`sub`) claim — the link key.
    provider_user_id TEXT NOT NULL,

    -- Cached profile data (informational; refreshed on repeat logins).
    email TEXT,
    name TEXT,
    avatar_url TEXT,

    -- Full verified claim set for audit/debugging.
    raw_claims JSONB NOT NULL DEFAULT '{}',

    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT valid_social_provider CHECK (provider IN ('google', 'apple'))
);

-- One external identity maps to exactly one Treato account.
CREATE UNIQUE INDEX idx_social_accounts_provider_sub
    ON social_accounts (provider, provider_user_id);

-- Fast lookup by user (account management / unlink).
CREATE INDEX idx_social_accounts_user ON social_accounts (user_id);

-- Email-based linking lookups.
CREATE INDEX idx_social_accounts_email ON social_accounts (provider, email);

-- ============================================================
-- CSRF / state for the web redirect flow (used in Phase C — the
-- website/clinic browser flow). The native POST /social/token flow
-- (Phase A) does not use this table. Created now to avoid a second
-- migration later.
-- ============================================================
CREATE TABLE social_login_states (
    id TEXT PRIMARY KEY,
    provider TEXT NOT NULL,
    -- Original OAuth params to restore after the provider round-trip.
    oauth_params JSONB NOT NULL DEFAULT '{}',
    nonce TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,

    CONSTRAINT valid_social_state_provider CHECK (provider IN ('google', 'apple'))
);

CREATE INDEX idx_social_login_states_expiry ON social_login_states (expires_at);
