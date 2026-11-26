-- Wave 4 (tokens and developers), M1: the developer scope registry and organization API keys.
--
-- developer_scopes is the vocabulary a key or a machine app may hold. Platform admins manage it,
-- so Treato ID's code does not need to know the scopes of the services that verify keys
-- (backendgo). It ships with Treato ID's own two. Retiring a scope (retired_at) stops new
-- credentials from holding it; at use time a key's verification answer and an app's granted
-- scopes are intersected with the non-retired scopes, and stored credentials are not rewritten.
--
-- org_api_keys: organization-owned keys, never personal ones. `id` is the base64url lookup id
-- inside `tsk_<live|dev>_<id>.<secret>` (the ':key_id' of the routes). Only the SHA-256 digest of
-- the secret is stored (32 raw bytes) and the last four characters as a hint; the secret itself
-- is shown once and cannot be recovered. Expiry is required. A key is live while revoked_at IS
-- NULL and expires_at is in the future (an index predicate cannot use now(), so the query checks
-- expiry).
--
-- org:credentials:write is the organization scope that lets a seat create and revoke keys and
-- machine apps. It goes to the owner and admin role of every organization type that has one
-- (advertiser_org has an owner and no admin: the join gives each type whichever it has).
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads these tables; keys stop verifying), then
--   DROP TABLE IF EXISTS org_api_keys, developer_scopes;
--   DELETE FROM organization_scopes WHERE name = 'org:credentials:write';  -- cascades to roles
-- and remove 080 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS developer_scopes (
    name        TEXT PRIMARY KEY CHECK (name ~ '^[a-z][a-z0-9_]*(:[a-z0-9_]+){1,3}$'),
    description TEXT NOT NULL DEFAULT '',
    created_by  UUID,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at  TIMESTAMPTZ
);

INSERT INTO developer_scopes (name, description) VALUES
    ('events:read',      'Read the organization''s event feed'),
    ('org:members:read', 'Read the organization''s members')
ON CONFLICT DO NOTHING;

CREATE TABLE IF NOT EXISTS org_api_keys (
    id              TEXT PRIMARY KEY,
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    secret_hash     BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    secret_hint     TEXT NOT NULL,
    scopes          TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 20),
    created_by      UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at      TIMESTAMPTZ NOT NULL,
    last_used_at    TIMESTAMPTZ,
    revoked_at      TIMESTAMPTZ,
    revoked_by      UUID
);
CREATE INDEX IF NOT EXISTS idx_org_api_keys_org ON org_api_keys (organization_id) WHERE revoked_at IS NULL;

INSERT INTO organization_scopes (name, description)
VALUES ('org:credentials:write', 'Create and revoke API keys and machine apps')
ON CONFLICT (name) DO NOTHING;

INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
FROM roles r JOIN organization_scopes s ON s.name = 'org:credentials:write'
WHERE r.org_type IS NOT NULL AND r.name IN ('owner', 'admin')
ON CONFLICT DO NOTHING;
