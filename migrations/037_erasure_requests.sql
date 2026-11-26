-- Erasure on request (docs/INTERNAL_ERASURE.md). Until now an erasure job only came from the
-- inactivity worker (migration 032). backendgo's purge worker also erased accounts, with raw
-- SQL against this database that predates passkeys, consents, merges, one-time tokens and the
-- proof. There is now one erasure path: `POST /internal/users/:user_id/erase`, called by the
-- machine client `treato-backend`, runs the same `ErasureStore` code as the inactivity worker
-- and stores the same proof.
--
--   erasure_jobs.reason           why the job exists: 'inactivity' (the worker; every row that
--                                 existed before this migration), 'user_request' (the person
--                                 asked) or 'admin' (staff asked). A request-driven job is
--                                 created and executed in one transaction, with no 48-hour
--                                 notice: the person asked for it.
--   erasure_jobs.idempotency_key  caller-chosen key of a request-driven job. UNIQUE (NULLs are
--                                 distinct), so a retry with the same key finds the stored
--                                 proof instead of erasing twice, and the key can never name
--                                 two jobs. NULL for inactivity jobs.
--
-- Rollback note: `ALTER TABLE erasure_jobs DROP COLUMN idempotency_key, DROP COLUMN reason;`
-- undoes this migration (the UNIQUE constraint goes with its column). Roll the code back
-- first: the erasure store reads and writes both columns, so newer code fails without them.
-- Dropping them loses the reason and the key of request-driven jobs but not their proofs;
-- accounts already erased stay erased. Export `erasure_jobs` first if the reasons matter.

ALTER TABLE erasure_jobs
    ADD COLUMN IF NOT EXISTS reason TEXT NOT NULL DEFAULT 'inactivity',
    ADD COLUMN IF NOT EXISTS idempotency_key TEXT NULL UNIQUE;

ALTER TABLE erasure_jobs
    ADD CONSTRAINT erasure_jobs_reason_known
    CHECK (reason IN ('inactivity', 'user_request', 'admin'));
