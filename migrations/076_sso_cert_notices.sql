-- Notices of an IdP signing certificate running out (enterprise SSO design, Phase B, commit B8).
--
-- A daily task mails every owner of an organization with a SAML connection when the newest IdP
-- certificate is 30, 14, 7 or 1 days from expiry, and once more when it has expired (threshold 0).
-- One row per (organization, certificate, threshold) is the claim that the notice went out: the
-- insert that wins (`ON CONFLICT DO NOTHING RETURNING`) sends, so two replicas send one set. A
-- threshold passed before the certificate was first seen is recorded without a mail. A failed send
-- deletes its row so the next run tries again.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   DROP TABLE sso_cert_notices;
-- and remove 076 from _sqlx_migrations.

CREATE TABLE sso_cert_notices (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    cert_sha256     TEXT NOT NULL,
    threshold_days  INT NOT NULL,
    sent_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, cert_sha256, threshold_days)
);
