-- Wave 4 (tokens and developers), K1: signing keys live in the database.
--
-- Until now the one RS256 key came from RSA_PRIVATE_KEY or a file; nothing could rotate it and
-- every instance had to be redeployed to change it. A row here is one key: the private half is a
-- `v1.` SecretBox blob of the PKCS#8 PEM (AES-256-GCM under SECRETS_MASTER_KEYS, associated data
-- `signing_key:<kid>`), NULL once the key is expired or revoked. There is no stored public key:
-- the JWKS and the verification keys are derived from the unsealed private key, and the derived
-- kid must equal the row's kid. A row that is not a sealed blob for its own kid is ignored, so
-- anyone who can write this table can change a status column but cannot add a key that signs.
-- There is deliberately no check tying `status` to `private_sealed`: that rule must hold even
-- for a row that bypassed such a check.
--
-- `kid` keeps today's derivation (first 8 bytes of SHA-256 of the modulus, hex), so the key the
-- process boots with today is imported under the kid backendgo and treato-chat already cache.
-- At most one `active` and one `pending` row exist (partial unique indexes). `signing_key_epoch`
-- is a one-row counter every change bumps; each change also sends
-- `pg_notify('signing_keys_changed', epoch)` so other instances reload.
--
-- Rollback note (manual; migrations are append-only): valid as written only before the first
-- rotation. Roll the code back first (the old code never reads these tables), then
--   DROP TABLE IF EXISTS signing_keys, signing_key_epoch;
-- and remove 078 from _sqlx_migrations. After a rotation the active key exists only as a sealed
-- blob and no export path is built: roll forward, or set RSA_PRIVATE_KEY to the original seed
-- key's PEM (still in Dokploy), deploy the old build, and expect up to one access-token lifetime
-- of 401s on tokens signed by the newer key (refresh tokens do not depend on the signing key).

CREATE TABLE IF NOT EXISTS signing_keys (
    kid            TEXT PRIMARY KEY CHECK (kid ~ '^[0-9a-f]{16}$'),   -- 8 bytes of SHA-256, hex
    alg            TEXT NOT NULL DEFAULT 'RS256' CHECK (alg = 'RS256'),
    private_sealed TEXT,                  -- 'v1.' SecretBox blob, AAD 'signing_key:<kid>'; NULL once expired or revoked
    status         TEXT NOT NULL CHECK (status IN ('pending','active','retired','expired','revoked')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    created_by     UUID,                  -- NULL for the boot import
    activate_at    TIMESTAMPTZ,           -- pending: earliest time it may sign
    activated_at   TIMESTAMPTZ,
    retired_at     TIMESTAMPTZ,
    verify_until   TIMESTAMPTZ,           -- retired: last time it stays in the JWKS
    revoked_at     TIMESTAMPTZ,
    revoked_reason TEXT CHECK (char_length(revoked_reason) <= 500)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_keys_active  ON signing_keys ((TRUE)) WHERE status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_signing_keys_pending ON signing_keys ((TRUE)) WHERE status = 'pending';

CREATE TABLE IF NOT EXISTS signing_key_epoch (
    id    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    epoch BIGINT NOT NULL DEFAULT 0
);
INSERT INTO signing_key_epoch (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING;
