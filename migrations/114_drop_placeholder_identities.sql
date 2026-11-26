-- Placeholder identities are gone (migration 110): a machine client can no longer register an
-- account by phone for someone else to claim later, and a code sign-in never asks "Is this you?".
-- A phone code proves the number and signs in (or signs up) its owner, as every other code does.
--
-- - `identity_claim_tickets`: dropped with its rows (single-use tickets, 300 seconds).
-- - `users.registered_by`, `users.placeholder_phone`, `users.claimed_at`,
--   `users.phone_disputed_at`, their index and their CHECK: dropped. An unclaimed placeholder
--   left behind becomes an ordinary account with no phone that nobody can sign in to (its number
--   was never in `users.phone` or `user_credentials`); erase it like any other account.
--
-- Rollback: not supported. Re-run migration 110's statements to bring the columns and the table
-- back; the values and tickets do not come back.

DROP TABLE IF EXISTS identity_claim_tickets;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_placeholder_phone_check;
DROP INDEX IF EXISTS idx_users_placeholder_phone;

ALTER TABLE users
    DROP COLUMN IF EXISTS registered_by,
    DROP COLUMN IF EXISTS placeholder_phone,
    DROP COLUMN IF EXISTS claimed_at,
    DROP COLUMN IF EXISTS phone_disputed_at;
