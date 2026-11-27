-- Management keys: bearer credentials for the admin API (`/admin/*`, `/clients*`) used by scripts
-- and infrastructure-as-code instead of a console browser session. See
-- docs/src/advanced/management-api.md.
--
-- A key acts as the console account that created it (an Owner), capped at the Admin console role
-- and at its scopes, and stops working when that account loses its console role, is suspended
-- or is erased (the row is deleted with the account). Only the SHA-256 digest of the secret is
-- kept (`lullaby_core::api_key`, prefix `lsa_`), with a four-character hint; the secret is shown
-- once at creation. Every key expires; `last_used_at` is written at most once a minute.
--
-- Roll back by hand: DROP TABLE management_keys; then delete version 4 from _sqlx_migrations.
-- Every key stops working; the console API keeps taking browser sessions only.

CREATE TABLE IF NOT EXISTS management_keys (
    id text NOT NULL,
    name text NOT NULL,
    secret_hash bytea NOT NULL,
    secret_hint text NOT NULL,
    scopes text[] NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    expires_at timestamp with time zone NOT NULL,
    last_used_at timestamp with time zone,
    revoked_at timestamp with time zone,
    revoked_by uuid,
    CONSTRAINT management_keys_pkey PRIMARY KEY (id),
    CONSTRAINT management_keys_name_check CHECK (char_length(name) >= 1 AND char_length(name) <= 100),
    CONSTRAINT management_keys_scopes_check CHECK (cardinality(scopes) >= 1 AND cardinality(scopes) <= 20),
    CONSTRAINT management_keys_secret_hash_check CHECK (octet_length(secret_hash) = 32),
    CONSTRAINT management_keys_expiry_check CHECK (expires_at > created_at),
    CONSTRAINT management_keys_created_by_fkey FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE CASCADE,
    CONSTRAINT management_keys_revoked_by_fkey FOREIGN KEY (revoked_by) REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS management_keys_created_by_idx ON management_keys (created_by);
