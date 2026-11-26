-- Retention schedule as data, and erasure jobs with proofs (docs/PLAN.md Phase 5;
-- docs/compliance/obligations.md section 1 "Retention and erasure" (DPDP Rules 2025 Rule 8),
-- section 2 (CERT-In 180-day logs), section 7 data-model table).
--
--   retention_policies  one row per data class: how many days it is kept after it stops being
--                       needed (`retain_days`, 0 = keep forever, as in the old config), the legal
--                       basis for that number, and who last changed it. The retention worker
--                       reads this table on every run; the `[retention]` config section is only
--                       the seed and the fallback when a class has no row.
--                       Rule 8(3): personal data, traffic data and logs are kept at least one
--                       year, so `audit_log` and `login_history` cannot hold 1..364 days (a CHECK
--                       here, and a guard in the store and the admin endpoint).
--   erasure_jobs        one row per scheduled erasure of an inactive account. A job is created
--                       with `scheduled_for` = now + 48 hours (the Rule 8 notice period); the
--                       notice email sets `notified_at`; any sign-in or authenticated request by
--                       the person cancels it (`cancelled_at`, `cancelled_reason`); a due job
--                       that was notified and not cancelled is executed (`executed_at`) and
--                       stores a `proof` (tables and row counts, tombstone id, sha256 of the
--                       canonical proof). No foreign key on `user_id`: the proof must outlive
--                       the account. At most one open job (neither executed nor cancelled) per
--                       user.
--   users.erasure_pending  TRUE while the user has an open job; lets the auth middleware skip
--                       the cancel query for everyone else.
--
-- Seeds mirror the old config defaults, except `login_history` (90 -> 365, Rule 8(3)) and the two
-- new classes. Existing rows are never overwritten (ON CONFLICT DO NOTHING).
--
-- Rollback note: `DROP TABLE erasure_jobs; DROP TABLE retention_policies;
-- ALTER TABLE users DROP COLUMN erasure_pending;` undoes this migration. Roll the code back
-- first: the user store reads `users.erasure_pending`, so newer code fails without it, and
-- older code simply goes back to the `[retention]` config section. Dropping `erasure_jobs`
-- destroys the erasure proofs; export them first. Accounts already erased stay erased.

CREATE TABLE IF NOT EXISTS retention_policies (
    data_class TEXT PRIMARY KEY,
    retain_days INT NOT NULL CHECK (retain_days >= 0 AND retain_days <= 36500),
    legal_basis TEXT NOT NULL,
    notes TEXT,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_by UUID NULL,
    CONSTRAINT retention_logs_min_one_year
        CHECK (data_class NOT IN ('audit_log', 'login_history') OR retain_days = 0 OR retain_days >= 365)
);

INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('login_history', 365,
     'DPDP Rules 2025 Rule 8(3): traffic data and logs kept at least one year; CERT-In Directions 28 Apr 2022 (180 days)',
     'Raised from 90 days. Cannot be set to 1-364 days.'),
    ('audit_log', 365,
     'DPDP Rules 2025 Rule 8(3): logs kept at least one year; CERT-In Directions 28 Apr 2022 (180 days)',
     'Cannot be set to 1-364 days.'),
    ('expired_sessions', 30,
     'Security operations: recent sessions help investigate account takeover; no statutory minimum',
     'Days after a session or token expires.'),
    ('temp_data', 1,
     'Operational: short-lived ceremony state (passkey and MFA challenges); purpose served at expiry',
     NULL),
    ('webhook_deliveries', 30,
     'Operational: delivery debugging and replay window; payloads are derived from the audit log',
     NULL),
    ('one_time_tokens', 1,
     'Operational: magic-link tokens; kept a day past expiry for abuse review, then purpose served',
     'Days after the token expired.'),
    ('inactive_accounts', 730,
     'DPDP Act 2023 s.8(7) and Rules 2025 Rule 8: erase personal data when the purpose is served',
     '48-hour notice before erasure'),
    ('deleted_account_tombstone', 365,
     'Keeps an erased account from being resurrected by a stale token or a restored backup; holds no personal data',
     'Days after the erasure job executed. 0 keeps tombstones forever.')
ON CONFLICT (data_class) DO NOTHING;

CREATE TABLE IF NOT EXISTS erasure_jobs (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    scheduled_for TIMESTAMPTZ NOT NULL,
    notified_at TIMESTAMPTZ NULL,
    cancelled_at TIMESTAMPTZ NULL,
    cancelled_reason TEXT NULL,
    executed_at TIMESTAMPTZ NULL,
    proof JSONB NULL
);

CREATE INDEX IF NOT EXISTS idx_erasure_jobs_due
    ON erasure_jobs (scheduled_for) WHERE executed_at IS NULL AND cancelled_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_erasure_jobs_one_open_per_user
    ON erasure_jobs (user_id) WHERE executed_at IS NULL AND cancelled_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_erasure_jobs_user ON erasure_jobs (user_id, created_at DESC);

ALTER TABLE users ADD COLUMN IF NOT EXISTS erasure_pending BOOLEAN NOT NULL DEFAULT FALSE;
