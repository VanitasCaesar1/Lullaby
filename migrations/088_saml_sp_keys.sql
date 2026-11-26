-- Enterprise SSO phase C, C1: one SAML service-provider key and certificate per organization.
--
-- A SAML connection can sign its AuthnRequests and LogoutResponses and decrypt assertions with
-- a key only Treato ID can open. A row here is one such key: `private_sealed` is a `v1.`
-- SecretBox blob of the PKCS#8 PEM (AES-256-GCM under SECRETS_MASTER_KEYS, associated data
-- `saml_sp_key:<organization_id>:<id>`), NULL once the key is wiped. The certificate is public and
-- stored beside it with its SHA-256 and expiry. The loader (treato-auth-core `saml_keys`) uses a
-- row only when the blob opens under its own organization and row and the certificate's public
-- key equals the unsealed key's, so anyone who can write this table can change a status but
-- cannot publish a certificate for a key Treato does not hold. As in 078 there is deliberately
-- no check tying `status` to `private_sealed`; the store refuses to insert a blob that is not a
-- sealed `v1.` blob.
--
-- States: `active` (signs, decrypts, published), `next` (published, decrypts, does not sign),
-- `retired` (decrypts only; wiped after `wipe_after`), `revoked` (wiped). Partial unique indexes
-- allow at most one row of each of the first three per organization. `saml_sp_key_epoch` is a
-- one-row counter every change bumps; each change also sends
-- `pg_notify('saml_sp_keys_changed', epoch)` so every instance drops its key cache.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the previous
-- build never reads these tables, but it refuses a SAML connection whose `sign_requests` is true:
-- run the jsonb_set reset in docs/designs/enterprise-sso-phase-c.md, "Rollout and rollback"),
-- then
--   DROP TABLE IF EXISTS saml_sp_keys, saml_sp_key_epoch;
-- and remove 088 from _sqlx_migrations. IdPs that imported a certificate keep their stored copy.

CREATE TABLE IF NOT EXISTS saml_sp_keys (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    status          TEXT NOT NULL CHECK (status IN ('active','next','retired','revoked')),
    private_sealed  TEXT,                 -- 'v1.' SecretBox blob, AAD 'saml_sp_key:<org>:<id>'; NULL once wiped
    certificate_pem TEXT NOT NULL,
    cert_sha256     TEXT NOT NULL,        -- lower-case hex of the DER digest, as sso_cert_notices uses
    not_after       TIMESTAMPTZ NOT NULL,
    created_by      UUID,                 -- NULL for a setup link and for the system
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    activated_at    TIMESTAMPTZ,
    retired_at      TIMESTAMPTZ,
    wipe_after      TIMESTAMPTZ,          -- retired: when the private half is wiped
    wiped_at        TIMESTAMPTZ
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_saml_sp_keys_active
    ON saml_sp_keys (organization_id) WHERE status = 'active';
CREATE UNIQUE INDEX IF NOT EXISTS uq_saml_sp_keys_next
    ON saml_sp_keys (organization_id) WHERE status = 'next';
CREATE UNIQUE INDEX IF NOT EXISTS uq_saml_sp_keys_retired
    ON saml_sp_keys (organization_id) WHERE status = 'retired';
CREATE INDEX IF NOT EXISTS idx_saml_sp_keys_org ON saml_sp_keys (organization_id);
CREATE INDEX IF NOT EXISTS idx_saml_sp_keys_wipe ON saml_sp_keys (wipe_after) WHERE status = 'retired';

CREATE TABLE IF NOT EXISTS saml_sp_key_epoch (
    id    BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
    epoch BIGINT NOT NULL DEFAULT 0
);
INSERT INTO saml_sp_key_epoch (id) VALUES (TRUE) ON CONFLICT (id) DO NOTHING;
