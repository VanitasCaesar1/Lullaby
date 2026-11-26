-- Placeholder identities (docs/designs/placeholder-identities.md, A1; Linear TRE-128).
--
-- A clinic on the Treato Network registers a patient at its desk; the backend asks Treato ID for an
-- id first (`POST /internal/users`). That id is a placeholder: an account nobody can sign in to.
-- When a person later proves the number by code, they are asked "Is this you?"; "Yes" signs them
-- in on the placeholder's id, "No" leaves the records with the placeholder and removes its number.
--
-- users gains:
--   registered_by      {"clinic_id", "client_id", "at", "given_name"}. Not null: the row was
--                      created as a placeholder (it stays set after a claim, as provenance).
--   placeholder_phone  The number the clinic registered, normalized as users.phone is. It is not
--                      in users.phone and not in user_credentials, so no sign-in, reset, attach or
--                      recovery lookup finds the row. Unique while set.
--   claimed_at         When a person proved the number and answered "Yes".
--   phone_disputed_at  When the number was removed by a "No" or by a collision with a verified
--                      owner. Cleared when the registering clinic sets a number again.
-- A placeholder is unclaimed while claimed_at is null, and claimable while placeholder_phone is set
-- and the row is active. The check keeps a number only on an unclaimed placeholder without a phone.
--
-- identity_claim_tickets: the ticket `POST /otp/verify` issues with the question (300 seconds,
-- single use). Like one_time_tokens (migration 029), only the SHA-256 (hex) of the 256-bit value is
-- stored, and a ticket is consumed by one `UPDATE ... WHERE consumed_at IS NULL AND expires_at >
-- NOW() RETURNING`. It is bound to the number and to the placeholder whose name was shown.
--
-- Rollback note (an older build ignores these columns and the table; roll the code back first,
-- then, if the columns must go):
--   DROP TABLE identity_claim_tickets;
--   ALTER TABLE users DROP CONSTRAINT users_placeholder_phone_check;
--   DROP INDEX idx_users_placeholder_phone;
--   ALTER TABLE users DROP COLUMN registered_by, DROP COLUMN placeholder_phone,
--       DROP COLUMN claimed_at, DROP COLUMN phone_disputed_at;
-- and remove 110 from _sqlx_migrations. Unclaimed placeholders then become ordinary accounts with
-- no phone that nobody can sign in to.

ALTER TABLE users ADD COLUMN IF NOT EXISTS registered_by JSONB;
ALTER TABLE users ADD COLUMN IF NOT EXISTS placeholder_phone TEXT;
ALTER TABLE users ADD COLUMN IF NOT EXISTS claimed_at TIMESTAMPTZ;
ALTER TABLE users ADD COLUMN IF NOT EXISTS phone_disputed_at TIMESTAMPTZ;

CREATE UNIQUE INDEX IF NOT EXISTS idx_users_placeholder_phone
    ON users (placeholder_phone) WHERE placeholder_phone IS NOT NULL;

ALTER TABLE users DROP CONSTRAINT IF EXISTS users_placeholder_phone_check;
ALTER TABLE users ADD CONSTRAINT users_placeholder_phone_check CHECK (
    placeholder_phone IS NULL
    OR (registered_by IS NOT NULL AND claimed_at IS NULL AND phone IS NULL)
);

CREATE TABLE IF NOT EXISTS identity_claim_tickets (
    id UUID PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    phone TEXT NOT NULL,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    consumed_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_identity_claim_tickets_expires
    ON identity_claim_tickets (expires_at);
CREATE INDEX IF NOT EXISTS idx_identity_claim_tickets_user
    ON identity_claim_tickets (user_id);
