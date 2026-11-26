-- Wave 4 (tokens and developers), M1: machine apps and their credentials.
--
-- A machine app is an organization's service that must verify offline: it trades a credential for
-- a short-lived JWT at /token (client-credentials grant). Apps are rows of their own, never rows
-- of oauth_clients: that table carries consent, redirects and first_party, and an
-- organization-owned client there could become a machine client and reach /internal/*.
-- `client_id` is m2m_<32 hex>; the prefix is reserved.
--
-- A credential is `tsm_<live|dev>_<id>.<secret>`; `id` is the lookup id, only the SHA-256 digest
-- of the secret is stored (32 raw bytes) with its last four characters as `hint`. "Live" is
-- revoked_at IS NULL (an index predicate cannot use now()); expiry is checked in the query. At
-- most two live credentials per app, so a secret can rotate without downtime, is enforced in a
-- transaction that locks the app row. Deleting an organization deletes its apps and credentials.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads these tables; org apps stop getting tokens), then
--   DROP TABLE IF EXISTS machine_app_credentials, machine_apps;
-- and remove 081 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS machine_apps (
    client_id       TEXT PRIMARY KEY CHECK (client_id ~ '^m2m_[0-9a-f]{32}$'),
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    name            TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 100),
    scopes          TEXT[] NOT NULL CHECK (cardinality(scopes) BETWEEN 1 AND 20),
    created_by      UUID NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    disabled_at     TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_machine_apps_org ON machine_apps (organization_id);

CREATE TABLE IF NOT EXISTS machine_app_credentials (
    id           TEXT PRIMARY KEY,
    client_id    TEXT NOT NULL REFERENCES machine_apps (client_id) ON DELETE CASCADE,
    secret_hash  BYTEA NOT NULL CHECK (octet_length(secret_hash) = 32),
    hint         TEXT NOT NULL,
    created_by   UUID NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at   TIMESTAMPTZ NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_machine_app_credentials_live
    ON machine_app_credentials (client_id) WHERE revoked_at IS NULL;
