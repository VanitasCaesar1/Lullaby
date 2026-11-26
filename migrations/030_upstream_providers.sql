-- Migration 028: upstream OIDC identity providers (Microsoft first)
--
-- One row per upstream provider the service signs users in with through
-- `/upstream/:provider/*`. `id` is the wire name (`microsoft`, `google-oidc`) and is what
-- `sign_in_experience.social` lists to offer the provider. The native Google and Apple flows
-- stay in `handlers/social.rs`; their ids (`google`, `apple`) are reserved by the admin API.
--
-- The client secret is NEVER stored here. `client_secret_ref` names an environment variable
-- (for example `UPSTREAM_SECRET_MICROSOFT`) that the process reads when it talks to the
-- provider's token endpoint; the value lives in Dokploy. Only names starting with
-- `UPSTREAM_SECRET_` are accepted, so a row can never point the service at another secret
-- such as `DATABASE_URL` or the JWT key. A NULL ref means a public client (PKCE only).
--
-- `trust_email`: treat the provider's `email` claim as verified when the ID token carries no
-- `email_verified` claim at all (Microsoft Entra never sends one). Leave it off for
-- multi-tenant endpoints, where any tenant admin can set any email; turn it on only for a
-- single-tenant issuer the hospital controls. An explicit `email_verified: false` is never
-- overridden.
--
-- Linked identities reuse `social_accounts` (migration 015), keyed on
-- `(provider, provider_user_id)`. That table only accepted 'google' and 'apple', so the
-- provider check is relaxed to the same id format used here.
--
-- ROLLBACK (manual; migrations are append-only):
--   DELETE FROM social_accounts WHERE provider NOT IN ('google', 'apple');
--   ALTER TABLE social_accounts DROP CONSTRAINT valid_social_provider;
--   ALTER TABLE social_accounts ADD CONSTRAINT valid_social_provider
--       CHECK (provider IN ('google', 'apple'));
--   DROP TABLE upstream_providers;
--   (then remove 028 from _sqlx_migrations)

CREATE TABLE upstream_providers (
    id TEXT PRIMARY KEY,
    display_name TEXT NOT NULL,
    kind TEXT NOT NULL DEFAULT 'oidc',
    issuer TEXT NOT NULL,
    client_id TEXT NOT NULL,
    client_secret_ref TEXT,
    scopes TEXT[] NOT NULL DEFAULT '{openid,profile,email}',
    use_pkce BOOLEAN NOT NULL DEFAULT TRUE,
    auto_link BOOLEAN NOT NULL DEFAULT FALSE,
    auto_onboarding BOOLEAN NOT NULL DEFAULT TRUE,
    trust_email BOOLEAN NOT NULL DEFAULT FALSE,
    allowed_domains TEXT[],
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

    CONSTRAINT upstream_provider_id_format CHECK (id ~ '^[a-z][a-z0-9-]{0,39}$'),
    CONSTRAINT upstream_provider_kind CHECK (kind IN ('oidc')),
    CONSTRAINT upstream_provider_secret_ref
        CHECK (client_secret_ref IS NULL OR client_secret_ref ~ '^UPSTREAM_SECRET_[A-Z0-9_]{1,64}$')
);

ALTER TABLE social_accounts DROP CONSTRAINT valid_social_provider;
ALTER TABLE social_accounts ADD CONSTRAINT valid_social_provider
    CHECK (provider ~ '^[a-z][a-z0-9-]{0,39}$');
