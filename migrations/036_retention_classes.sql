-- Retention classes for the data-map follow-ups (docs/PLAN.md Phase 5;
-- docs/compliance/data-map.md section 3 items 1 to 4).
--
--   merge_snapshots  `account_merges.donor_snapshot` is `row_to_json` of the donor's whole
--                    `users` row. It is nulled this many days after the merge (default 90) and
--                    at once when either side of the merge is erased. The merge row itself is
--                    kept as the audit trail. The column was NOT NULL; it is nullable now.
--   invitations      `organization_invitations` that are accepted, expired or revoked (or
--                    pending and past `expires_at`) are deleted this many days after they
--                    closed (default 90). Pending invitations that can still be accepted are
--                    never touched.
--   otp_challenges   `health_otp_challenges` hold the phone or email the code was sent to.
--                    Deleted this many days after they were created (default 1).
--
--   maintenance_runs one row per one-off maintenance step that ran, so a boot-time job does not
--                    rescan on every start. The first user is `redact_legacy_audit_details`.
--
-- Same rules as migration 032: a class that already has a row is never overwritten
-- (ON CONFLICT DO NOTHING); 0 keeps the data forever; the one-year floor and its CHECK
-- constraint apply to `audit_log` and `login_history` only, so none of these three classes is
-- guarded and each may be set to any value from 0 to 36500.
--
-- Rollback note: roll the code back first (older `MergeStore` cannot decode a NULL snapshot).
--   UPDATE account_merges SET donor_snapshot = '{}'::jsonb WHERE donor_snapshot IS NULL;
--   ALTER TABLE account_merges ALTER COLUMN donor_snapshot SET NOT NULL;
--   DELETE FROM retention_policies
--       WHERE data_class IN ('merge_snapshots', 'invitations', 'otp_challenges');
--   DROP TABLE maintenance_runs;
-- Snapshots already nulled and contact data already deleted do not come back.

ALTER TABLE account_merges ALTER COLUMN donor_snapshot DROP NOT NULL;

CREATE TABLE IF NOT EXISTS maintenance_runs (
    name TEXT PRIMARY KEY,
    ran_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    result JSONB NOT NULL DEFAULT '{}'
);

INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('merge_snapshots', 90,
     'DPDP Act 2023 s.8(7) and Rules 2025 Rule 8: the snapshot holds a whole user row; purpose served once the merge can no longer be rolled back',
     'Days after the merge. Also nulled when the donor or the survivor is erased. The merge row is kept.'),
    ('invitations', 90,
     'DPDP Act 2023 s.8(7): the invitee email or phone is personal data of a person who may never have had an account; purpose served once the invitation is closed',
     'Days after an invitation was accepted, expired or revoked. Pending invitations that can still be accepted are never deleted.'),
    ('otp_challenges', 1,
     'Operational: the challenge holds the phone or email the code was sent to; purpose served once the sign-in is done or expired',
     'Days after the challenge was created.')
ON CONFLICT (data_class) DO NOTHING;
