-- Branding edited in the console (`/admin/branding`, `/admin/clients/:id/branding`) and the files
-- it uses (`/admin/branding/assets`). See `lullaby_common::branding` for how the layers merge:
-- an app's row over the app's registration (`oauth_clients`), over the deployment's row, over
-- `[branding]` in config.toml and the environment.
--
-- `branding_settings` holds one row (`id = 'deployment'`), created empty at boot: `settings` is
-- the deployment's product name and look (only what the console changed; config fills the rest),
-- `texts` the changed words per language (`{"en": {"sign_in.title": "..."}}`). Every write takes
-- a new `version`, which each instance polls to reload the brand it caches.
--
-- `client_branding` is an app's own layer, removed with the app.
--
-- `branding_assets` holds uploaded logos, icons, background images and fonts, addressed by the
-- SHA-256 of their bytes (so an address never changes meaning and can be cached for good). Their
-- type is sniffed from the bytes and SVG is checked before it is stored (`branding_assets`).
--
-- The older per-app colour columns of `oauth_clients` (primary_color, background_color,
-- accent_color, custom_css_url, favicon_url, login_message) are still read, below an app's row.
--
-- Roll back by hand: DROP TABLE branding_assets; DROP TABLE client_branding;
-- DROP TABLE branding_settings; DROP SEQUENCE branding_version_seq; then delete version 3 from
-- _sqlx_migrations. The pages then use `[branding]` only.

CREATE SEQUENCE IF NOT EXISTS branding_version_seq;

CREATE TABLE IF NOT EXISTS branding_settings (
    id text DEFAULT 'deployment' NOT NULL,
    settings jsonb DEFAULT '{}'::jsonb NOT NULL,
    texts jsonb DEFAULT '{}'::jsonb NOT NULL,
    version bigint DEFAULT nextval('branding_version_seq') NOT NULL,
    updated_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT branding_settings_pkey PRIMARY KEY (id),
    CONSTRAINT branding_settings_id_check CHECK (id = 'deployment'),
    CONSTRAINT branding_settings_settings_check CHECK (
        jsonb_typeof(settings) = 'object' AND octet_length(settings::text) <= 65536
    ),
    CONSTRAINT branding_settings_texts_check CHECK (
        jsonb_typeof(texts) = 'object' AND octet_length(texts::text) <= 262144
    ),
    CONSTRAINT branding_settings_updated_by_fkey FOREIGN KEY (updated_by)
        REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS client_branding (
    client_id text NOT NULL,
    settings jsonb DEFAULT '{}'::jsonb NOT NULL,
    version bigint DEFAULT nextval('branding_version_seq') NOT NULL,
    updated_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT client_branding_pkey PRIMARY KEY (client_id),
    CONSTRAINT client_branding_settings_check CHECK (
        jsonb_typeof(settings) = 'object' AND octet_length(settings::text) <= 65536
    ),
    CONSTRAINT client_branding_client_id_fkey FOREIGN KEY (client_id)
        REFERENCES oauth_clients(id) ON DELETE CASCADE,
    CONSTRAINT client_branding_updated_by_fkey FOREIGN KEY (updated_by)
        REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS branding_assets (
    id text NOT NULL,
    content_type text NOT NULL,
    extension text NOT NULL,
    byte_size integer NOT NULL,
    bytes bytea NOT NULL,
    created_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT branding_assets_pkey PRIMARY KEY (id),
    CONSTRAINT branding_assets_id_check CHECK (id ~ '^[0-9a-f]{64}$'),
    CONSTRAINT branding_assets_type_check CHECK (content_type IN (
        'image/png', 'image/jpeg', 'image/gif', 'image/webp', 'image/x-icon', 'image/svg+xml',
        'font/woff2', 'font/woff'
    )),
    CONSTRAINT branding_assets_extension_check CHECK (
        extension IN ('png', 'jpg', 'gif', 'webp', 'ico', 'svg', 'woff2', 'woff')
    ),
    CONSTRAINT branding_assets_size_check CHECK (
        byte_size > 0 AND byte_size <= 1048576 AND octet_length(bytes) = byte_size
    ),
    CONSTRAINT branding_assets_created_by_fkey FOREIGN KEY (created_by)
        REFERENCES users(id) ON DELETE SET NULL
);
