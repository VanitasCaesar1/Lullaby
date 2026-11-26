-- Incident records (docs/PLAN.md Phase 5; docs/compliance/incident-runbook.md;
-- docs/compliance/obligations.md section 1 "Breach notification" (DPDP Rules 2025 Rule 7) and
-- section 2 (CERT-In 6-hour reporting), section 7 data-model table).
--
--   incidents  one row per security incident or personal-data breach, written by staff through
--              /admin/incidents. It holds the clocks an auditor asks for: when the incident was
--              detected, contained, resolved, reported to CERT-In, reported to the Data
--              Protection Board and when affected people were told, plus a short summary, the
--              number of people affected and `evidence_audit_export_id`, the identifier the
--              founder gave to the audit-log export kept as evidence (the export endpoint does
--              not mint an id; see the runbook, step "Preserve evidence").
--              `severity` is one of low, medium, high, critical (runbook section 2).
--              The CHECK constraints stop a clock from preceding `detected_at`; the admin
--              endpoint validates the same rules first and answers 400.
--              Rows are never deleted by the retention worker: an incident record is evidence.
--              `summary` and `title` are free text and must not hold personal data (the runbook
--              says so); `affected_user_count` is a number, never a list of people.
--
-- Rollback note: `DROP TABLE incidents;` undoes this migration. Roll the code back first: the
-- /admin/incidents endpoints answer 500 without the table. Dropping the table destroys the
-- incident register; export it first (GET /admin/incidents).

CREATE TABLE IF NOT EXISTS incidents (
    id UUID PRIMARY KEY,
    severity TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
    title TEXT NOT NULL,
    detected_at TIMESTAMPTZ NOT NULL,
    contained_at TIMESTAMPTZ NULL,
    resolved_at TIMESTAMPTZ NULL,
    reported_cert_in_at TIMESTAMPTZ NULL,
    reported_board_at TIMESTAMPTZ NULL,
    principals_notified_at TIMESTAMPTZ NULL,
    summary TEXT NOT NULL DEFAULT '',
    affected_user_count INT NULL CHECK (affected_user_count IS NULL OR affected_user_count >= 0),
    evidence_audit_export_id UUID NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT incidents_contained_after_detected
        CHECK (contained_at IS NULL OR contained_at >= detected_at),
    CONSTRAINT incidents_resolved_after_detected
        CHECK (resolved_at IS NULL OR resolved_at >= detected_at),
    CONSTRAINT incidents_cert_in_after_detected
        CHECK (reported_cert_in_at IS NULL OR reported_cert_in_at >= detected_at),
    CONSTRAINT incidents_board_after_detected
        CHECK (reported_board_at IS NULL OR reported_board_at >= detected_at),
    CONSTRAINT incidents_principals_after_detected
        CHECK (principals_notified_at IS NULL OR principals_notified_at >= detected_at)
);

CREATE INDEX IF NOT EXISTS idx_incidents_detected ON incidents (detected_at DESC, id);
CREATE INDEX IF NOT EXISTS idx_incidents_open ON incidents (detected_at DESC) WHERE resolved_at IS NULL;
