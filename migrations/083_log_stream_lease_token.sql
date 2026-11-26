-- Wave 4 review fix (M1): a lease token for log streams.
--
-- `claim` stamps a fresh random token with the lease and hands it to the worker; `release`,
-- `checkpoint` and `record_failure` only act while the stream still carries that token. A pass
-- whose lease ran out and was claimed by another instance can therefore no longer release the
-- new holder's lease, move its checkpoint or clear its lease, so the same events are not sent
-- twice. NULL while no lease is held.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   ALTER TABLE log_streams DROP COLUMN IF EXISTS lease_token;
-- and remove 083 from _sqlx_migrations.

ALTER TABLE log_streams ADD COLUMN IF NOT EXISTS lease_token UUID;
