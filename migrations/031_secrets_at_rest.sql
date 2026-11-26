-- Migration 029: secrets at rest (envelope encryption bookkeeping)
--
-- No existing column changes shape. The store layer now writes these values as
-- `v1.<kid>.<nonce>.<ciphertext+tag>` (AES-256-GCM, key list in env SECRETS_MASTER_KEYS,
-- first entry active) and still reads old plaintext rows until a rotation rewrites them:
--   users.totp_secret          TEXT   (the blob itself)
--   users.backup_codes         JSONB  (a JSON string holding the blob; `[]` stays `[]`)
--   webhooks.secret            TEXT   (the blob itself)
--   organizations.sso_config   JSONB  (client_secret, private_key, ... inside the document)
--
-- `secret_key_versions` only records which key ids have been in use and when, so an operator
-- can see which keys are still active or retired. The keys themselves are NEVER stored here.
-- `POST /admin/secrets/rotate` registers the configured ids (the active one with
-- retired_at NULL, the others retired_at = now) and re-encrypts every row not already under
-- the active id; `GET /admin/secrets/status` counts the rows still on another id or plaintext.
-- A key id may be dropped from SECRETS_MASTER_KEYS once that count is zero.
--
-- ROLLBACK (manual; migrations are append-only):
--   Rows written by this release are encrypted and an older build cannot read them. Before
--   rolling the code back, keep SECRETS_MASTER_KEYS set and decrypt every row in place
--   (there is no endpoint for that: write the plaintext back through a one-off script that
--   uses the same keys), or restore the affected columns from a backup taken before the
--   release. Only then:
--   DROP TABLE secret_key_versions;
--   (then remove 029 from _sqlx_migrations)

CREATE TABLE secret_key_versions (
    kid TEXT PRIMARY KEY,
    activated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    retired_at TIMESTAMPTZ
);
