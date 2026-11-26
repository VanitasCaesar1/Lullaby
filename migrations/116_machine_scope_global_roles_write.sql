-- Machine clients grant global roles with one scope, `global_roles:write`, for any global role
-- (a `roles` row with no organization type). It replaces `platform_roles:doctor_creator` and
-- `platform_roles:admin`, which split the roles by the names one deployment used. A client that
-- held either old scope now holds the new one; no client id is special any more.
--
-- Rollback (manual; migrations are append-only): roll the code back first, then give each
-- client that holds `global_roles:write` the old scope(s) it needs, for example
--   UPDATE oauth_clients SET scopes = (scopes - 'global_roles:write')
--       || '["platform_roles:doctor_creator", "platform_roles:admin"]'::jsonb
--     WHERE scopes ? 'global_roles:write';
-- and remove 116 from _sqlx_migrations.

UPDATE oauth_clients
SET scopes = (scopes - 'platform_roles:doctor_creator' - 'platform_roles:admin')
    || CASE WHEN scopes ? 'global_roles:write' THEN '[]'::jsonb
            ELSE '["global_roles:write"]'::jsonb END
WHERE scopes ?| ARRAY['platform_roles:doctor_creator', 'platform_roles:admin'];
