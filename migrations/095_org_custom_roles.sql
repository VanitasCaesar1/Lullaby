-- Custom roles per organization (docs/designs/console-team-roles-and-custom-roles.md, Part B,
-- row OR1): an organization's owner or admin defines roles of its own as named bundles of the
-- existing scope vocabulary and gives them to members next to the template roles.
--
-- Three tables, not rows of `roles`. Every reader of template roles selects "template" by
-- `roles.org_type IS NOT NULL`; an org's custom role stored there would be returned for every
-- org, and `checked_role_ids` would accept another org's role id. Separate tables mean no query
-- that reads template roles can ever return a custom role, and the composite foreign key on the
-- holder table means a member of org A cannot hold a role of org B: the database refuses it.
--
--   organization_custom_roles         the role: slug (unique per org), display name, version.
--   organization_custom_role_scopes   role -> scope, from the `organization_scopes` registry.
--   organization_member_custom_roles  who holds it. `(organization_id, custom_role_id)` is a
--                                     composite foreign key to the role's `(organization_id, id)`.
--
-- The holder-to-role key is the default NO ACTION, not RESTRICT. Both refuse deleting a held role,
-- but NO ACTION checks at the end of the statement, so deleting an organization (which cascades
-- to its roles and to its members and their holder rows in one statement) cannot trip over the
-- order of the cascade. The application refuses a held role earlier with `role_in_use`.
--
-- A custom role is never a seat: it adds scopes to tokens and nothing else. The holder table
-- reuses migration 047's trigger function, so a holder change queues one seat recompute (which
-- finds no tuple change: `seat_relations` reads template roles only) and bumps
-- `users.authz_version`, which tells a gateway the token's scopes are stale.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   DROP TRIGGER IF EXISTS authz_dirty_member_custom_role ON organization_member_custom_roles;
--   DROP TABLE organization_member_custom_roles, organization_custom_role_scopes,
--              organization_custom_roles;
-- (the shared function authz_member_role_changed() stays) and remove 095 from _sqlx_migrations.
-- Holders lose their custom scopes at once.
-- Rolling back 080 (org_api_keys) while this migration stays: its DELETE of the scope
-- 'org:credentials:write' is refused as long as a custom role holds it (the scope key from
-- organization_custom_role_scopes does not cascade), so first
--   DELETE FROM organization_custom_role_scopes
--    WHERE scope_id = (SELECT id FROM organization_scopes WHERE name = 'org:credentials:write');
-- (a role left with no scope is then useless; delete it, or give it another scope).

CREATE TABLE IF NOT EXISTS organization_custom_roles (
    id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations (id) ON DELETE CASCADE,
    slug            TEXT NOT NULL
        CHECK (slug ~ '^[a-z0-9]+(-[a-z0-9]+)*$' AND char_length(slug) BETWEEN 2 AND 40),
    display_name    TEXT NOT NULL CHECK (char_length(display_name) BETWEEN 1 AND 60),
    description     TEXT CHECK (char_length(description) <= 300),
    version         BIGINT NOT NULL DEFAULT 1,
    created_by      UUID,
    updated_by      UUID,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (organization_id, slug),
    UNIQUE (organization_id, id)
);

CREATE TABLE IF NOT EXISTS organization_custom_role_scopes (
    custom_role_id UUID NOT NULL REFERENCES organization_custom_roles (id) ON DELETE CASCADE,
    scope_id       UUID NOT NULL REFERENCES organization_scopes (id) ON DELETE RESTRICT,
    PRIMARY KEY (custom_role_id, scope_id)
);
CREATE INDEX IF NOT EXISTS idx_org_custom_role_scopes_scope
    ON organization_custom_role_scopes (scope_id);

CREATE TABLE IF NOT EXISTS organization_member_custom_roles (
    organization_id UUID NOT NULL,
    user_id         UUID NOT NULL,
    custom_role_id  UUID NOT NULL,
    granted_by      UUID,
    granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, user_id, custom_role_id),
    FOREIGN KEY (organization_id, user_id)
        REFERENCES organization_members (organization_id, user_id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id, custom_role_id)
        REFERENCES organization_custom_roles (organization_id, id)
);
CREATE INDEX IF NOT EXISTS idx_org_member_custom_roles_user
    ON organization_member_custom_roles (user_id);
CREATE INDEX IF NOT EXISTS idx_org_member_custom_roles_role
    ON organization_member_custom_roles (custom_role_id);

DROP TRIGGER IF EXISTS authz_dirty_member_custom_role ON organization_member_custom_roles;
CREATE TRIGGER authz_dirty_member_custom_role
    AFTER INSERT OR DELETE ON organization_member_custom_roles
    FOR EACH ROW EXECUTE FUNCTION authz_member_role_changed();
