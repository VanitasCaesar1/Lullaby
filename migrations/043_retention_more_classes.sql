-- Retention for three tables that were never purged (C8 in
-- docs/audits/clients-db-auth-2026-10-26.md; plan step W1.0e).
--
--   idempotency_keys   `health_idempotency`: a key only matters until its `expires_at`.
--                      Deleted this many days after it expired (default 1).
--   recovery_attempts  `recovery_attempts` hold verification data, IP and user agent of an
--                      account-recovery request. Closed attempts (any status but `pending`) are
--                      deleted this many days after they were resolved, or created when never
--                      resolved (default 365, kept a year as security evidence). Pending
--                      attempts are never touched.
--   known_ips          `user_known_ips`: an address not seen for this many days is forgotten
--                      (default 365); signing in from it again counts as a new address.
--
-- Same rules as migrations 034 and 036: a class that already has a row is never overwritten
-- (ON CONFLICT DO NOTHING); 0 keeps the data forever; none of these classes is under the
-- one-year floor, so each may be set to any value from 0 to 36500.
--
-- Rollback note: roll the code back first, then
--   DELETE FROM retention_policies
--       WHERE data_class IN ('idempotency_keys', 'recovery_attempts', 'known_ips');
--   DROP INDEX IF EXISTS idx_health_idempotency_expires;
--   DROP INDEX IF EXISTS idx_user_known_ips_last_seen;
-- Rows already deleted do not come back.

CREATE INDEX IF NOT EXISTS idx_health_idempotency_expires ON health_idempotency (expires_at);
CREATE INDEX IF NOT EXISTS idx_user_known_ips_last_seen ON user_known_ips (last_seen);

INSERT INTO retention_policies (data_class, retain_days, legal_basis, notes) VALUES
    ('idempotency_keys', 1,
     'Operational: a replay key has no use after it expires',
     'Days after the key expired.'),
    ('recovery_attempts', 365,
     'DPDP Act 2023 s.8(7): verification data, IP and user agent of a recovery request; kept a year as security evidence, then purpose served',
     'Days after a closed attempt was resolved (or created, if it never was). Pending attempts are never deleted.'),
    ('known_ips', 365,
     'DPDP Act 2023 s.8(7): an IP address tied to an account; purpose (spotting new sign-in places) served once the address is a year stale',
     'Days since the address was last seen. A forgotten address counts as new at the next sign-in.')
ON CONFLICT (data_class) DO NOTHING;
