-- Email and SMS providers saved in the console (`/admin/messaging`). A saved provider wins over
-- `[email]` / `[sms]` and the environment for its channel; with none saved the channel runs from the
-- environment as before. One row per channel and slot: today only the `default` slot is written; a
-- later per-message routing can name other slots without changing this table.
--
-- `settings` holds the provider's non-secret fields. `secrets` is one JSON object of the provider's
-- secrets (API key, password, auth token, webhook signing secret), sealed as a whole with
-- `SECRETS_MASTER_KEYS` (associated data `messaging_secrets:<channel>:<slot>`); the API never
-- returns it. `secret_hints` keeps what the console may show of each secret (set, last four
-- characters of a key or token, when it was set). Every write takes a new `version` from the
-- sequence, so `(max(version), count(*))` changes on every write and each instance reloads when
-- its poll sees it move.
--
-- Roll back by hand: DROP TABLE messaging_delivery_status; DROP TABLE messaging_providers;
-- DROP SEQUENCE messaging_provider_version_seq; then delete version 2 from _sqlx_migrations. Every channel
-- then runs from the environment again.

CREATE SEQUENCE messaging_provider_version_seq;

CREATE TABLE messaging_providers (
    channel text NOT NULL,
    slot text DEFAULT 'default' NOT NULL,
    provider text NOT NULL,
    settings jsonb DEFAULT '{}'::jsonb NOT NULL,
    secrets text DEFAULT '' NOT NULL,
    secret_hints jsonb DEFAULT '{}'::jsonb NOT NULL,
    version bigint DEFAULT nextval('messaging_provider_version_seq') NOT NULL,
    updated_by uuid,
    created_at timestamp with time zone DEFAULT now() NOT NULL,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT messaging_providers_pkey PRIMARY KEY (channel, slot),
    CONSTRAINT messaging_providers_channel_check CHECK (channel IN ('email', 'sms')),
    CONSTRAINT messaging_providers_slot_check CHECK (slot ~ '^[a-z0-9_-]{1,64}$'),
    CONSTRAINT messaging_providers_provider_check CHECK (
        (channel = 'email' AND provider IN ('smtp', 'resend', 'webhook', 'log'))
        OR (channel = 'sms' AND provider IN ('twilio', 'webhook', 'message_central', 'log'))
    ),
    CONSTRAINT messaging_providers_settings_check CHECK (jsonb_typeof(settings) = 'object'),
    CONSTRAINT messaging_providers_hints_check CHECK (jsonb_typeof(secret_hints) = 'object'),
    CONSTRAINT messaging_providers_updated_by_fkey FOREIGN KEY (updated_by)
        REFERENCES users(id) ON DELETE SET NULL
);

-- The outcome of the last delivery attempts per channel, for the console's status line: when the
-- last one succeeded and failed, and how the last failure failed. Never an address, a code or a
-- message body.
CREATE TABLE messaging_delivery_status (
    channel text NOT NULL,
    provider text NOT NULL,
    last_success_at timestamp with time zone,
    last_failure_at timestamp with time zone,
    last_error_class text,
    last_error text,
    updated_at timestamp with time zone DEFAULT now() NOT NULL,
    CONSTRAINT messaging_delivery_status_pkey PRIMARY KEY (channel),
    CONSTRAINT messaging_delivery_status_channel_check CHECK (channel IN ('email', 'sms')),
    CONSTRAINT messaging_delivery_status_class_check CHECK (
        last_error_class IS NULL OR last_error_class IN ('rejected', 'unavailable', 'misconfigured')
    ),
    CONSTRAINT messaging_delivery_status_error_check CHECK (
        last_error IS NULL OR char_length(last_error) <= 200
    )
);
