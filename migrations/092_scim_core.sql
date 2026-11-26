-- Enterprise SSO phase E, E1a: SCIM directories, tokens, users, groups, members, the recompute
-- queue, request errors and group-role mappings (docs/designs/enterprise-sso-scim-phase-e.md).
--
-- Nothing reads these tables until the SCIM routes land (E2a), and `SCIM_ENABLED` keeps those
-- routes answering 404 until a live IdP pass has been done. `scim_tokens` keeps only the SHA-256 of
-- a `tscim_` token. All three partial unique indexes of `scim_users` carry `deleted_at IS NULL`
-- (QE4), so a person deleted by the IdP can be created again and can link to the account the
-- deleted row held. The composite foreign keys make a member row or a queue row able to name only
-- a user and a group of one directory (S13).
--
-- Rollback note (manual; migrations are append-only): roll the code back first (the old build has
-- no /scim routes), then
--   DROP TABLE IF EXISTS org_idp_group_roles, scim_request_errors, scim_recompute_queue,
--       scim_group_members, scim_groups, scim_users, scim_tokens, scim_directories;
-- and remove 092 from _sqlx_migrations.

CREATE TABLE IF NOT EXISTS scim_directories (
    id               UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id  UUID NOT NULL UNIQUE REFERENCES organizations (id) ON DELETE CASCADE,
    state            TEXT NOT NULL DEFAULT 'observing'
        CHECK (state IN ('observing', 'authoritative', 'paused')),
    resume_state     TEXT CHECK (resume_state IN ('observing', 'authoritative')),
    seat_rule        TEXT NOT NULL DEFAULT 'mapped_groups'
        CHECK (seat_rule IN ('mapped_groups', 'all')),
    dry_run_at       TIMESTAMPTZ,
    dry_run_by       UUID,
    authoritative_at TIMESTAMPTZ,
    authoritative_by UUID,
    created_by       UUID,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((state = 'paused') = (resume_state IS NOT NULL))
);

CREATE TABLE IF NOT EXISTS scim_tokens (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_id UUID NOT NULL REFERENCES scim_directories (id) ON DELETE CASCADE,
    token_hash   TEXT NOT NULL UNIQUE,
    label        TEXT CHECK (label IS NULL OR char_length(label) <= 80),
    created_by   UUID,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_used_at TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_scim_tokens_directory ON scim_tokens (directory_id);

CREATE TABLE IF NOT EXISTS scim_users (
    id             UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_id   UUID NOT NULL REFERENCES scim_directories (id) ON DELETE CASCADE,
    user_id        UUID REFERENCES users (id) ON DELETE SET NULL,
    user_name      TEXT NOT NULL,
    external_id    TEXT,
    work_email     TEXT,
    active         BOOLEAN NOT NULL,
    display_name   TEXT,
    link_state     TEXT NOT NULL
        CHECK (link_state IN ('pending_create', 'created', 'linked', 'pending_link',
                              'unlinked', 'conflict')),
    resource       JSONB NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deactivated_at TIMESTAMPTZ,
    deleted_at     TIMESTAMPTZ,
    UNIQUE (directory_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_users_user_name
    ON scim_users (directory_id, lower(user_name)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_users_external
    ON scim_users (directory_id, external_id)
    WHERE external_id IS NOT NULL AND deleted_at IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_users_account
    ON scim_users (directory_id, user_id) WHERE user_id IS NOT NULL AND deleted_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_scim_users_work_email ON scim_users (directory_id, work_email);
CREATE INDEX IF NOT EXISTS idx_scim_users_account ON scim_users (user_id) WHERE user_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS scim_groups (
    id           UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    directory_id UUID NOT NULL REFERENCES scim_directories (id) ON DELETE CASCADE,
    display_name TEXT NOT NULL,
    external_id  TEXT,
    resource     JSONB NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deleted_at   TIMESTAMPTZ,
    UNIQUE (directory_id, id)
);
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_group_external
    ON scim_groups (directory_id, external_id)
    WHERE external_id IS NOT NULL AND deleted_at IS NULL;

CREATE TABLE IF NOT EXISTS scim_group_members (
    directory_id UUID NOT NULL,
    group_id     UUID NOT NULL,
    scim_user_id UUID NOT NULL,
    PRIMARY KEY (group_id, scim_user_id),
    FOREIGN KEY (directory_id, group_id)
        REFERENCES scim_groups (directory_id, id) ON DELETE CASCADE,
    FOREIGN KEY (directory_id, scim_user_id)
        REFERENCES scim_users (directory_id, id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_scim_group_members_user ON scim_group_members (scim_user_id);

CREATE TABLE IF NOT EXISTS scim_recompute_queue (
    id              BIGSERIAL PRIMARY KEY,
    directory_id    UUID NOT NULL,
    scim_user_id    UUID NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'processing', 'done', 'failed')),
    attempts        INT NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    claimed_at      TIMESTAMPTZ,
    last_error      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    FOREIGN KEY (directory_id, scim_user_id)
        REFERENCES scim_users (directory_id, id) ON DELETE CASCADE
);
-- One pending row per user: a change while the worker runs queues a fresh pending row.
CREATE UNIQUE INDEX IF NOT EXISTS uq_scim_recompute_pending
    ON scim_recompute_queue (scim_user_id) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_scim_recompute_due
    ON scim_recompute_queue (next_attempt_at) WHERE status IN ('pending', 'processing');
CREATE INDEX IF NOT EXISTS idx_scim_recompute_directory ON scim_recompute_queue (directory_id, status);

-- What an IdP request got wrong, for the owner's console. No attribute values and no IP.
CREATE TABLE IF NOT EXISTS scim_request_errors (
    id           BIGSERIAL PRIMARY KEY,
    directory_id UUID NOT NULL REFERENCES scim_directories (id) ON DELETE CASCADE,
    token_id     UUID,
    at           TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    method       TEXT NOT NULL,
    route        TEXT NOT NULL,
    status       INT NOT NULL,
    scim_type    TEXT,
    detail       TEXT
);
CREATE INDEX IF NOT EXISTS idx_scim_request_errors_directory ON scim_request_errors (directory_id, at DESC);
CREATE INDEX IF NOT EXISTS idx_scim_request_errors_at ON scim_request_errors (at);

-- Group to role mappings (E8). Empty until an owner makes one.
CREATE TABLE IF NOT EXISTS org_idp_group_roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    group_key       TEXT NOT NULL,
    role_id         UUID NOT NULL REFERENCES roles (id),
    grants_admin    BOOLEAN NOT NULL DEFAULT FALSE,
    created_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, group_key, role_id)
);
