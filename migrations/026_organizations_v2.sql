-- Organizations v2 (docs/PLAN.md Phase 4 item 3, part A: data model;
-- docs/LOGTO_GAP.md section 1 rows organizations, organization_roles/scopes,
-- organization_user_relations, organization_invitations, organization_jit_*).
--
-- What changes
--   organizations                 + kind, parent_id, path, custom_data, branding, status.
--                                 `path` is the slash-separated ancestor ids, root first, each
--                                 followed by '/': a root is '', its child is '<root>/', a
--                                 grandchild '<root>/<child>/'. The store maintains it.
--   organization_scopes           the organization permission vocabulary (org:members:write ...).
--   organization_role_scopes      role -> scope. Roles are the existing `roles` rows whose
--                                 org_type is set: one template shared by all organizations.
--   organization_member_roles     many roles per member. `organization_members.role` (one text)
--                                 and `organization_members.roles` (jsonb names) stay: the
--                                 token claims still read the jsonb array, so the store writes
--                                 it in step with this table. The read path for scopes and for
--                                 the members list prefers organization_member_roles.
--   organization_members          + status (active/invited/suspended), invited_by.
--   organization_invitations      email or phone invitee, hashed single-use token, one pending
--                                 invitation per invitee per organization.
--   organization_jit_domains/roles  verified email domain -> auto-join with default roles.
--
-- Backfills
--   organization_member_roles: one row per existing member and role name found in
--   organization_members.role or organization_members.roles, resolved against the clinic
--   template first, then any other template (advertiser_org). The default text 'member' has no
--   role row and is skipped, so a plain member has no organization scopes until assigned a role.
--   organization_jit_domains: only domain_verifications rows with verified = TRUE (first
--   verifier of a domain wins). org_domains has no verification flag, so it is NOT migrated:
--   treating an unverified claim as verified would let any organization auto-join a domain.
--
-- A `viewer` clinic role is added (read-only scopes) because the template had none.
--
-- Rollback note (nothing outside this feature reads these objects; roll the code back first):
--   DROP TABLE organization_jit_roles, organization_jit_domains, organization_invitations,
--              organization_member_roles, organization_role_scopes, organization_scopes;
--   ALTER TABLE organization_members DROP COLUMN status, DROP COLUMN invited_by;
--   ALTER TABLE organizations DROP COLUMN kind, DROP COLUMN parent_id, DROP COLUMN path,
--              DROP COLUMN custom_data, DROP COLUMN branding, DROP COLUMN status;
--   DELETE FROM roles WHERE name = 'viewer' AND org_type = 'clinic';
-- Dropping parent_id first loses the hierarchy; the flat organizations are unaffected.

-- ============================================
-- organizations: hierarchy, kind, branding
-- ============================================

ALTER TABLE organizations
    ADD COLUMN IF NOT EXISTS kind TEXT NOT NULL DEFAULT 'clinic'
        CHECK (kind IN ('hospital', 'clinic', 'department', 'company')),
    ADD COLUMN IF NOT EXISTS parent_id UUID NULL REFERENCES organizations(id) ON DELETE RESTRICT,
    ADD COLUMN IF NOT EXISTS path TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS custom_data JSONB NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS branding JSONB NOT NULL DEFAULT '{}',
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'suspended', 'archived'));

CREATE INDEX IF NOT EXISTS idx_org_parent ON organizations (parent_id);
CREATE INDEX IF NOT EXISTS idx_org_path ON organizations (path text_pattern_ops);

-- ============================================
-- organization_members: status, inviter
-- ============================================

ALTER TABLE organization_members
    ADD COLUMN IF NOT EXISTS status TEXT NOT NULL DEFAULT 'active'
        CHECK (status IN ('active', 'invited', 'suspended')),
    ADD COLUMN IF NOT EXISTS invited_by UUID NULL;

-- ============================================
-- Organization scopes and role -> scope template
-- ============================================

CREATE TABLE IF NOT EXISTS organization_scopes (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS organization_role_scopes (
    org_role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    scope_id UUID NOT NULL REFERENCES organization_scopes(id) ON DELETE CASCADE,
    PRIMARY KEY (org_role_id, scope_id)
);
CREATE INDEX IF NOT EXISTS idx_org_role_scopes_scope ON organization_role_scopes (scope_id);

INSERT INTO organization_scopes (name, description) VALUES
    ('org:members:read', 'See the organization''s members and their roles'),
    ('org:members:write', 'Invite members, change member roles, remove members'),
    ('org:settings:write', 'Change organization settings, create child organizations, set auto-join'),
    ('org:billing:write', 'Manage billing and payment details'),
    ('org:patients:read', 'View patient records'),
    ('org:patients:write', 'Create and edit patient records'),
    ('org:appointments:read', 'View appointments'),
    ('org:appointments:write', 'Create and change appointments'),
    ('org:prescriptions:write', 'Write prescriptions')
ON CONFLICT (name) DO NOTHING;

-- A read-only clinic role (the template had none).
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
VALUES ('viewer', 'Viewer', 'Read-only access within a clinic', 'clinic', FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- Attach scope sets to the existing organization roles.
INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
FROM (VALUES
    -- clinic
    ('clinic', 'owner', 'org:members:read'), ('clinic', 'owner', 'org:members:write'),
    ('clinic', 'owner', 'org:settings:write'), ('clinic', 'owner', 'org:billing:write'),
    ('clinic', 'owner', 'org:patients:read'), ('clinic', 'owner', 'org:patients:write'),
    ('clinic', 'owner', 'org:appointments:read'), ('clinic', 'owner', 'org:appointments:write'),
    ('clinic', 'owner', 'org:prescriptions:write'),
    ('clinic', 'admin', 'org:members:read'), ('clinic', 'admin', 'org:members:write'),
    ('clinic', 'admin', 'org:settings:write'), ('clinic', 'admin', 'org:billing:write'),
    ('clinic', 'admin', 'org:patients:read'), ('clinic', 'admin', 'org:patients:write'),
    ('clinic', 'admin', 'org:appointments:read'), ('clinic', 'admin', 'org:appointments:write'),
    ('clinic', 'admin', 'org:prescriptions:write'),
    ('clinic', 'doctor', 'org:patients:read'), ('clinic', 'doctor', 'org:patients:write'),
    ('clinic', 'doctor', 'org:appointments:read'), ('clinic', 'doctor', 'org:appointments:write'),
    ('clinic', 'doctor', 'org:prescriptions:write'),
    ('clinic', 'nurse', 'org:patients:read'), ('clinic', 'nurse', 'org:patients:write'),
    ('clinic', 'nurse', 'org:appointments:read'), ('clinic', 'nurse', 'org:appointments:write'),
    ('clinic', 'staff', 'org:appointments:read'), ('clinic', 'staff', 'org:appointments:write'),
    ('clinic', 'staff', 'org:patients:read'),
    ('clinic', 'receptionist', 'org:appointments:read'),
    ('clinic', 'receptionist', 'org:appointments:write'),
    ('clinic', 'receptionist', 'org:patients:read'),
    ('clinic', 'lab_tech', 'org:patients:read'), ('clinic', 'lab_tech', 'org:appointments:read'),
    ('clinic', 'pharmacist', 'org:patients:read'),
    ('clinic', 'viewer', 'org:members:read'), ('clinic', 'viewer', 'org:patients:read'),
    ('clinic', 'viewer', 'org:appointments:read'),
    -- advertiser_org
    ('advertiser_org', 'owner', 'org:members:read'), ('advertiser_org', 'owner', 'org:members:write'),
    ('advertiser_org', 'owner', 'org:settings:write'), ('advertiser_org', 'owner', 'org:billing:write'),
    ('advertiser_org', 'campaign_manager', 'org:members:read'),
    ('advertiser_org', 'analyst', 'org:members:read'),
    ('advertiser_org', 'billing_admin', 'org:members:read'),
    ('advertiser_org', 'billing_admin', 'org:billing:write')
) AS m(org_type, role_name, scope_name)
JOIN roles r ON r.org_type = m.org_type AND r.name = m.role_name
JOIN organization_scopes s ON s.name = m.scope_name
ON CONFLICT DO NOTHING;

-- ============================================
-- Many roles per member
-- ============================================

CREATE TABLE IF NOT EXISTS organization_member_roles (
    organization_id UUID NOT NULL,
    user_id UUID NOT NULL,
    role_id UUID NOT NULL REFERENCES roles(id),
    granted_by UUID NULL,
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (organization_id, user_id, role_id),
    FOREIGN KEY (organization_id, user_id)
        REFERENCES organization_members (organization_id, user_id) ON DELETE CASCADE
);
CREATE INDEX IF NOT EXISTS idx_org_member_roles_user ON organization_member_roles (user_id);

-- One row per existing member and role name (text column plus the jsonb names), clinic
-- template first, then any other organization template.
INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_at)
SELECT DISTINCT ON (om.organization_id, om.user_id, n.name)
       om.organization_id, om.user_id, r.id, om.joined_at
FROM organization_members om
CROSS JOIN LATERAL (
    SELECT om.role AS name
    UNION
    SELECT e FROM jsonb_array_elements_text(om.roles) AS e
) AS n(name)
JOIN roles r ON r.name = n.name AND r.org_type IS NOT NULL
ORDER BY om.organization_id, om.user_id, n.name, (r.org_type = 'clinic') DESC
ON CONFLICT DO NOTHING;

-- ============================================
-- Invitations
-- ============================================

CREATE TABLE IF NOT EXISTS organization_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    inviter_id UUID NOT NULL,
    invitee_identifier TEXT NOT NULL,
    invitee_kind TEXT NOT NULL CHECK (invitee_kind IN ('email', 'phone')),
    role_ids UUID[] NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'accepted', 'expired', 'revoked')),
    -- SHA-256 hex of the plaintext token; the plaintext is returned once and never stored.
    token_hash TEXT NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    accepted_user_id UUID NULL
);
-- One pending invitation per invitee per organization.
CREATE UNIQUE INDEX IF NOT EXISTS uq_org_invitation_pending
    ON organization_invitations (organization_id, invitee_identifier) WHERE status = 'pending';
CREATE INDEX IF NOT EXISTS idx_org_invitations_org ON organization_invitations (organization_id);

-- ============================================
-- Just-in-time joining by verified email domain
-- ============================================

CREATE TABLE IF NOT EXISTS organization_jit_domains (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    email_domain TEXT NOT NULL CHECK (email_domain = lower(email_domain)),
    verified BOOLEAN NOT NULL DEFAULT FALSE,
    PRIMARY KEY (organization_id, email_domain)
);
-- A verified domain belongs to exactly one organization.
CREATE UNIQUE INDEX IF NOT EXISTS uq_org_jit_domain_verified
    ON organization_jit_domains (email_domain) WHERE verified;

CREATE TABLE IF NOT EXISTS organization_jit_roles (
    organization_id UUID NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
    role_id UUID NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
    PRIMARY KEY (organization_id, role_id)
);

INSERT INTO organization_jit_domains (organization_id, email_domain, verified)
SELECT DISTINCT ON (lower(dv.domain)) dv.organization_id, lower(dv.domain), TRUE
FROM domain_verifications dv
WHERE dv.verified
ORDER BY lower(dv.domain), dv.verified_at NULLS LAST, dv.created_at
ON CONFLICT DO NOTHING;
