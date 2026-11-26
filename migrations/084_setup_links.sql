-- Enterprise SSO phase D, D3: setup links and their portal sessions.
--
-- A setup link lets an organization's owner hand SSO setup to one outside person (an IT contact)
-- who has no Treato account. The link is a bearer credential to one organization's SSO
-- configuration: only the SHA-256 of the token is stored (`token_hash`), the contact's address is
-- personal data that the retention class `setup_links` scrubs (D9a), and a revoked, expired or
-- completed link stops working at once because every request reads this row.
--
-- One active link per organization: a partial unique index over rows with no `revoked_at`. A
-- link lives 1 to 30 days (the checks; `issue` computes `expires_at` in SQL from the same NOW()
-- that defaults `created_at`, so the one-day floor holds exactly). `failed_codes` and
-- `lock_count` drive the progressive lock (1 hour, 6 hours, then 24 hours) that refuses new
-- sign-ins and never revokes. `domains_added` only goes up: it counts every domain the link has
-- added, deleted or not, and is bumped (cap checked) in the transaction of the insert, so the
-- ten-domain cap cannot be dodged by adding and deleting in a loop or by adding in parallel.
-- `issued_by` and `revoked_by` have no foreign key: an erased user
-- must not break the audit story. A portal session is its own row (not a `sessions` row, which
-- needs a user); the cookie carries a 256-bit secret whose SHA-256 is `secret_hash`.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old build
-- has no /setup routes, so an issued link simply stops working), then
--   DROP TABLE IF EXISTS setup_link_sessions, setup_links;
-- and remove 084 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS setup_links (
    id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id     UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    token_hash          TEXT NOT NULL UNIQUE,
    contact_email       TEXT,
    contact_scrubbed_at TIMESTAMPTZ,
    intents             TEXT[] NOT NULL
        CHECK (cardinality(intents) BETWEEN 1 AND 4
               AND intents <@ ARRAY['domain', 'sso', 'scim', 'audit_stream']),
    issued_by           UUID NOT NULL,
    issued_by_power     TEXT NOT NULL CHECK (issued_by_power IN ('owner', 'platform_admin')),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at          TIMESTAMPTZ NOT NULL,
    revoked_at          TIMESTAMPTZ,
    revoked_by          UUID,
    revoked_reason      TEXT CHECK (revoked_reason IN ('revoked', 'replaced', 'completed', 'expired')),
    failed_codes        INT NOT NULL DEFAULT 0,
    lock_count          INT NOT NULL DEFAULT 0,
    domains_added       INT NOT NULL DEFAULT 0 CHECK (domains_added >= 0),
    locked_until        TIMESTAMPTZ,
    last_verified_at    TIMESTAMPTZ,
    completed_at        TIMESTAMPTZ,
    CHECK (expires_at >= created_at + INTERVAL '1 day'
           AND expires_at <= created_at + INTERVAL '30 days'),
    CHECK ((revoked_at IS NULL) = (revoked_reason IS NULL))
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_setup_links_active
    ON setup_links (organization_id) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS setup_link_sessions (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    link_id      UUID NOT NULL REFERENCES setup_links (id) ON DELETE CASCADE,
    secret_hash  TEXT NOT NULL UNIQUE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL,
    fresh_until  TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_setup_link_sessions_link ON setup_link_sessions (link_id);
