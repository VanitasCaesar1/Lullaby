-- Wave 4 (tokens and developers), T1: one JWT template per application.
--
-- An app that wants claims of its own in its access tokens gets a row here: a JSON object of
-- named claims, each a closed source (`user.public_metadata.<path>`, `org.public_metadata.<path>`,
-- `org.id`, `org.slug`, `org.kind`, `membership.role`, `membership.roles`) or a literal, with an
-- optional default. The rendered claims ride in `treato.custom` of that app's access tokens only
-- (T2); nothing here is ever read for another client, an ID token or an M2M token. The sources
-- cannot name private metadata, email, phone or name: the Rust model (`treato_common::
-- jwt_template`) has no variant for them and validates every save, so the column is not a way to
-- reach them either. The CHECK is the same 4 KiB cap the model enforces on the saved document.
--
-- No row means the app's tokens carry exactly the claims they carried before this table existed.
-- `version` is the optimistic-lock counter the console sends back as `expected_version`.
-- `ON DELETE CASCADE`: deleting an application deletes its template with it.
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old code
-- never reads this table; tokens return to the base claims), then
--   DROP TABLE IF EXISTS jwt_templates;
-- and remove 079 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS jwt_templates (
    client_id  TEXT PRIMARY KEY REFERENCES oauth_clients (id) ON DELETE CASCADE,
    claims     JSONB NOT NULL CHECK (octet_length(claims::text) <= 4096),
    version    INTEGER NOT NULL DEFAULT 1,
    updated_by UUID,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
