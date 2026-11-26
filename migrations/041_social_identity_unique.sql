-- Migration 039: one Google and one Apple identity per account.
--
-- `social_accounts` (015) is unique on `(provider, provider_user_id)`, so one external identity
-- belongs to one account, but nothing stopped one account from holding two identities of the
-- same provider: the e-mail link in `handlers/social.rs` read the account's links and then
-- inserted, and two sign-ins at once (or the old code, which did not read them) could both
-- pass. The app refuses a second identity with a 409; this index makes the refusal atomic.
--
-- The index covers 'google' and 'apple' only. Upstream OIDC providers (028) share the table
-- and enforce their own one-per-provider rule in code, and their insert is
-- `ON CONFLICT (provider, provider_user_id)`, which would turn a violation of this index into
-- an error.
--
-- Existing duplicates are removed first, keeping the earliest identity of each
-- (user_id, provider) pair (`created_at`, then `id`). The identities removed can no longer
-- sign in; the account keeps the one it linked first.
--
-- ROLLBACK (manual; migrations are append-only):
--   DROP INDEX idx_social_accounts_user_provider;
--   (then remove 039 from _sqlx_migrations; the duplicates deleted above are not restored)

DELETE FROM social_accounts s
USING (
    SELECT id,
           ROW_NUMBER() OVER (PARTITION BY user_id, provider ORDER BY created_at, id) AS rn
    FROM social_accounts
    WHERE provider IN ('google', 'apple')
) ranked
WHERE s.id = ranked.id AND ranked.rn > 1;

CREATE UNIQUE INDEX idx_social_accounts_user_provider
    ON social_accounts (user_id, provider)
    WHERE provider IN ('google', 'apple');
