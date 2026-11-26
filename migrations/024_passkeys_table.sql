-- Passkeys move out of the `users.webauthn_credentials` JSONB array into a table
-- (Rauthy shape: credential_id unique, serialized webauthn-rs `Passkey` JSON,
-- aaguid, user_verified, backup flags, name, created, last used).
--
-- `passkey` holds the serialized webauthn-rs `Passkey` (the value of the
-- `credential` key inside the old `StoredPasskey` wrapper). `credential_id` is
-- the raw credential id bytes (`Passkey.cred.cred_id`, base64url in JSON).
-- `transports` is the `cred.transports` array when the authenticator reported
-- one. `platform` is reserved for native enrollment (ios, android, web).
--
-- `users.webauthn_credentials` is NOT dropped here and is no longer read or
-- written by the application. Drop it in a later migration once prod has run
-- this one and the backfill below has been verified.
--
-- Rollback note: `DROP TABLE passkeys;` undoes this migration. The old JSONB
-- column still holds every passkey that existed when this ran, so rolling the
-- code back to the JSONB readers restores those; passkeys enrolled after this
-- migration exist only in `passkeys` and would have to be copied back by hand
-- (or re-enrolled) before dropping the table.

CREATE TABLE passkeys (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    credential_id BYTEA NOT NULL UNIQUE,
    name TEXT NOT NULL,
    passkey JSONB NOT NULL,
    aaguid BYTEA NULL,
    user_verified BOOLEAN NOT NULL DEFAULT FALSE,
    backup_eligible BOOLEAN NOT NULL DEFAULT FALSE,
    backup_state BOOLEAN NOT NULL DEFAULT FALSE,
    transports JSONB NULL,
    platform TEXT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ NULL
);

CREATE INDEX idx_passkeys_user_id ON passkeys (user_id);

-- backfill:start
-- One row per element of every user's `webauthn_credentials` array. Each element
-- is `{id, name, credential_data, created_at, last_used}` where `credential_data`
-- is the JSON text of a `StoredPasskey { id, name, credential: Passkey, .. }`.
-- Elements that do not parse (the old readers skipped them too) are skipped with
-- a warning that carries only the user id and SQLSTATE. Re-running is a no-op
-- for credentials already present (ON CONFLICT DO NOTHING).
DO $backfill$
DECLARE
    r RECORD;
    stored JSONB;
    pk JSONB;
    cid TEXT;
    cid_bytes BYTEA;
    pid UUID;
    created TIMESTAMPTZ;
    used TIMESTAMPTZ;
    pname TEXT;
    inserted_count INT := 0;
    skipped_count INT := 0;
BEGIN
    FOR r IN
        SELECT u.id AS user_id, e.elem AS elem
        FROM users u
        CROSS JOIN LATERAL jsonb_array_elements(
            CASE WHEN jsonb_typeof(u.webauthn_credentials) = 'array'
                 THEN u.webauthn_credentials ELSE '[]'::jsonb END
        ) AS e(elem)
    LOOP
        BEGIN
            stored := (r.elem->>'credential_data')::jsonb;
            pk := stored->'credential';
            cid := pk->'cred'->>'cred_id';
            IF cid IS NULL OR cid = '' THEN
                RAISE EXCEPTION 'no credential id';
            END IF;
            cid_bytes := decode(
                rpad(
                    replace(replace(cid, '-', '+'), '_', '/'),
                    length(cid) + ((4 - length(cid) % 4) % 4),
                    '='
                ),
                'base64'
            );

            BEGIN
                pid := (r.elem->>'id')::uuid;
            EXCEPTION WHEN OTHERS THEN
                pid := gen_random_uuid();
            END;

            BEGIN
                created := COALESCE(
                    (r.elem->>'created_at')::timestamptz,
                    to_timestamp((stored->>'created_at')::bigint)
                );
            EXCEPTION WHEN OTHERS THEN
                created := NULL;
            END;
            created := COALESCE(created, NOW());

            BEGIN
                used := COALESCE(
                    (r.elem->>'last_used')::timestamptz,
                    to_timestamp((stored->>'last_used_at')::bigint)
                );
            EXCEPTION WHEN OTHERS THEN
                used := NULL;
            END;

            pname := COALESCE(NULLIF(r.elem->>'name', ''), NULLIF(stored->>'name', ''), 'Passkey');

            INSERT INTO passkeys (
                id, user_id, credential_id, name, passkey, aaguid,
                user_verified, backup_eligible, backup_state, transports,
                platform, created_at, last_used_at
            ) VALUES (
                pid, r.user_id, cid_bytes, pname, pk, NULL,
                COALESCE((pk->'cred'->>'user_verified')::boolean, FALSE),
                COALESCE((pk->'cred'->>'backup_eligible')::boolean, FALSE),
                COALESCE((pk->'cred'->>'backup_state')::boolean, FALSE),
                NULLIF(pk->'cred'->'transports', 'null'::jsonb),
                NULL, created, used
            )
            ON CONFLICT DO NOTHING;

            IF FOUND THEN
                inserted_count := inserted_count + 1;
            END IF;
        EXCEPTION WHEN OTHERS THEN
            skipped_count := skipped_count + 1;
            RAISE WARNING 'passkey backfill skipped an element for user % (sqlstate %)', r.user_id, SQLSTATE;
        END;
    END LOOP;
    RAISE NOTICE 'passkey backfill: % inserted, % skipped', inserted_count, skipped_count;
END
$backfill$;
-- backfill:end
