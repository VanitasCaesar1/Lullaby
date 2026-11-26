-- Consent records and rights requests (docs/PLAN.md Phase 5; docs/compliance/obligations.md
-- section 1 "Consent and notice" and "Rights", section 7 data-model table). DPDP Rules 2025,
-- in force ~13 May 2027.
--
--   consent_notices  one row per (purpose, version, language): the standalone notice a person was
--                    shown. `body_url` points at the published text, `body_hash` is the SHA-256 of
--                    the text as published, so a later edit of the page cannot rewrite what a
--                    person agreed to. A new version retires the older ones (`retired_at`).
--   consents         one row per grant, never rewritten: `withdrawn_at` is the only column that
--                    changes after insert. `evidence` holds the request id and salted hashes of
--                    the IP and user agent (never the raw values). For a minor, `guardian_user_id`
--                    is the verified parent or guardian who consented.
--   rights_requests  access, correction, erasure, grievance and nomination requests with an SLA
--                    clock: `due_at` = `received_at` + 90 days (the Rule 14 ceiling). No foreign
--                    key on `user_id`: an erasure request must outlive the account it erased, as
--                    proof it was handled. `export_audit_id` is the audit event of the data export
--                    that answered an access request (audit rows can be pruned, so no FK).
--   users            `is_minor` and `guardian_user_id` (Act s.9: verifiable parental consent).
--
-- Seed: one notice per purpose (account, health_data, marketing), version 1, language en,
-- published now. `body_url` is a placeholder path and `body_hash` the SHA-256 of that path; the
-- founder replaces both by publishing version 2 through POST /admin/consent-notices.
--
-- Rollback note: `DROP TABLE rights_requests; DROP TABLE consents; DROP TABLE consent_notices;
-- ALTER TABLE users DROP COLUMN guardian_user_id, DROP COLUMN is_minor;` undoes this migration.
-- Roll the code back first: the user store reads the two users columns, so older code is fine
-- but newer code fails without them. Dropping `consents` destroys the DPDP consent record; take
-- a backup first.

CREATE TABLE IF NOT EXISTS consent_notices (
    id UUID PRIMARY KEY,
    purpose TEXT NOT NULL,
    version INT NOT NULL,
    language TEXT NOT NULL,
    title TEXT,
    body_url TEXT NOT NULL,
    body_hash BYTEA NOT NULL,
    published_at TIMESTAMPTZ NOT NULL,
    retired_at TIMESTAMPTZ,
    UNIQUE (purpose, version, language)
);

CREATE TABLE IF NOT EXISTS consents (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    purpose TEXT NOT NULL,
    notice_id UUID REFERENCES consent_notices (id),
    granted_at TIMESTAMPTZ NOT NULL,
    withdrawn_at TIMESTAMPTZ,
    channel TEXT NOT NULL CHECK (channel IN ('web', 'health_app', 'doctor_app', 'admin', 'import')),
    evidence JSONB NOT NULL DEFAULT '{}',
    guardian_user_id UUID
);

CREATE INDEX IF NOT EXISTS idx_consents_user_purpose_granted
    ON consents (user_id, purpose, granted_at DESC);

CREATE TABLE IF NOT EXISTS rights_requests (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('access', 'correction', 'erasure', 'grievance', 'nomination')),
    status TEXT NOT NULL CHECK (status IN ('received', 'in_progress', 'fulfilled', 'rejected')),
    received_at TIMESTAMPTZ NOT NULL,
    due_at TIMESTAMPTZ NOT NULL,
    fulfilled_at TIMESTAMPTZ,
    details JSONB NOT NULL DEFAULT '{}',
    export_audit_id UUID,
    handled_by UUID,
    response TEXT
);

CREATE INDEX IF NOT EXISTS idx_rights_requests_status_due
    ON rights_requests (status, due_at);
CREATE INDEX IF NOT EXISTS idx_rights_requests_user_received
    ON rights_requests (user_id, received_at DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS is_minor BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE users ADD COLUMN IF NOT EXISTS guardian_user_id UUID;

INSERT INTO consent_notices (id, purpose, version, language, title, body_url, body_hash, published_at)
SELECT gen_random_uuid(), s.purpose, 1, 'en', s.title, '/legal/' || s.purpose,
       sha256(convert_to('/legal/' || s.purpose, 'UTF8')), NOW()
FROM (VALUES
    ('account', 'Your Treato account'),
    ('health_data', 'Your health data'),
    ('marketing', 'Updates and offers')
) AS s (purpose, title)
ON CONFLICT (purpose, version, language) DO NOTHING;
