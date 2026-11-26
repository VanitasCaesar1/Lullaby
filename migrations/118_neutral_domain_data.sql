-- Migration 118: Lullaby ships no industry vocabulary in its data.
--
-- Earlier migrations seeded one product's domain: healthcare and advertising permissions (007),
-- clinic and advertiser organization role templates with their seat roles (007, 014, 021, 026,
-- 047, 103), platform roles for that product's staff (007, 102), organization kinds named after
-- hospitals and clinics (026), patient, appointment and prescription organization scopes (026),
-- consent channels named after two apps and a health-data notice (033). This migration removes
-- all of it and leaves a small neutral set an operator builds on.
--
-- What remains
--   organizations.kind     'organization' (default), 'department' or 'team'. hospital, clinic and
--                          company become 'organization'; department stays.
--   role template          one template, `roles.org_type = 'organization'`, shared by every kind:
--                            owner   members read/write, settings, billing, credentials
--                            admin   members read/write, settings, credentials (no billing)
--                            member  members read
--                          An organization adds its own roles as custom roles (migration 095).
--   organization scopes    org:members:read, org:members:write, org:settings:write,
--                          org:billing:write, org:credentials:write. The patient, appointment and
--                          prescription scopes are deleted, and with them any custom role's use.
--   global roles           `admin` only. The seeded user, doctor, creator, advertiser, super_admin,
--                          support and compliance_officer rows are deleted (with their grants).
--                          A global role an operator created is untouched.
--   permissions            none seeded: the 007 vocabulary (healthcare, social, ads, admin,
--                          platform) is deleted with every role -> permission mapping. The
--                          table and `resolve_org_permissions` stay for operators' own rows.
--   consents.channel       'web', 'mobile', 'admin' or 'import'. 'health_app' and 'doctor_app'
--                          rows become 'mobile' (the evidence is otherwise unchanged).
--   consent notices        the 'account' notice's seeded title loses the product name; the
--                          'health_data' notice is deleted unless a consent points at it.
--
-- Seats: an owner or admin of an old template becomes owner or admin of the new one; every other
-- old template role (doctor, nurse, staff, viewer, campaign_manager ...) is taken away, so the
-- person keeps the seat with no template role (the legacy `role` column says `member`). Their
-- JIT defaults, directory group mappings and pending invitations lose those roles the same way.
-- Sessions carry the organization's kind in `sessions.org_type` from now on.
--
-- ROLLBACK (manual; migrations are append-only): restore the CHECKs of 026 and 033 and re-run the
-- seeds of 007, 014, 021, 026, 047, 102 and 103. Removed seats are not restored.

-- ── Organization kinds ──────────────────────────────────────────────────────

ALTER TABLE organizations DROP CONSTRAINT IF EXISTS organizations_kind_check;
UPDATE organizations SET kind = 'organization' WHERE kind NOT IN ('department', 'team');
ALTER TABLE organizations
    ALTER COLUMN kind SET DEFAULT 'organization',
    ADD CONSTRAINT organizations_kind_check CHECK (kind IN ('organization', 'department', 'team'));

-- ── The one role template ───────────────────────────────────────────────────

INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('owner', 'Owner', 'Full control of the organization, billing included', 'organization', FALSE, TRUE),
    ('admin', 'Admin', 'Manage members, settings and credentials; no billing', 'organization', FALSE, TRUE),
    ('member', 'Member', 'See the organization''s members', 'organization', TRUE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- Old template role id -> new template role id (owner and admin only).
CREATE TEMPORARY TABLE role_remap ON COMMIT DROP AS
SELECT old.id AS old_id, new.id AS new_id
FROM roles old
JOIN roles new ON new.name = old.name AND new.org_type = 'organization'
WHERE old.org_type IS NOT NULL AND old.org_type <> 'organization'
  AND old.name IN ('owner', 'admin');

-- Every template role this migration removes.
CREATE TEMPORARY TABLE old_template_roles ON COMMIT DROP AS
SELECT id FROM roles WHERE org_type IS NOT NULL AND org_type <> 'organization';

-- Seats: owner and admin move to the new template, the rest are taken away.
INSERT INTO organization_member_roles (organization_id, user_id, role_id, granted_by, granted_at)
SELECT mr.organization_id, mr.user_id, m.new_id, mr.granted_by, mr.granted_at
FROM organization_member_roles mr JOIN role_remap m ON m.old_id = mr.role_id
ON CONFLICT DO NOTHING;
DELETE FROM organization_member_roles WHERE role_id IN (SELECT id FROM old_template_roles);

-- The legacy columns the token claims read follow the role rows (as
-- `sync_legacy_member_columns` writes them).
UPDATE organization_members om SET
    roles = COALESCE((SELECT jsonb_agg(x.name ORDER BY x.rank, x.name) FROM (
        SELECT r.name, CASE r.name WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END AS rank
        FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id
        WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id) x), '[]'::jsonb),
    role = CASE
        WHEN EXISTS (SELECT 1 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id
            WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id
            AND r.name = 'owner') THEN 'owner'
        WHEN EXISTS (SELECT 1 FROM organization_member_roles mr JOIN roles r ON r.id = mr.role_id
            WHERE mr.organization_id = om.organization_id AND mr.user_id = om.user_id
            AND r.name = 'admin') THEN 'admin'
        ELSE 'member' END
WHERE EXISTS (SELECT 1 FROM jsonb_array_elements_text(om.roles) AS e(name)
              WHERE e.name NOT IN ('owner', 'admin', 'member'))
   OR om.role NOT IN ('owner', 'admin', 'member');

-- JIT defaults and directory group mappings: same remap, the rest dropped.
INSERT INTO organization_jit_roles (organization_id, role_id)
SELECT j.organization_id, m.new_id
FROM organization_jit_roles j JOIN role_remap m ON m.old_id = j.role_id
ON CONFLICT DO NOTHING;
DELETE FROM organization_jit_roles WHERE role_id IN (SELECT id FROM old_template_roles);

INSERT INTO org_idp_group_roles (organization_id, group_key, role_id, grants_admin, created_by, created_at)
SELECT g.organization_id, g.group_key, m.new_id, g.grants_admin, g.created_by, g.created_at
FROM org_idp_group_roles g JOIN role_remap m ON m.old_id = g.role_id
ON CONFLICT DO NOTHING;
DELETE FROM org_idp_group_roles WHERE role_id IN (SELECT id FROM old_template_roles);

-- Invitations name role ids in an array (no foreign key).
UPDATE organization_invitations i SET role_ids = ARRAY(
    SELECT DISTINCT COALESCE(m.new_id, r.id)
    FROM unnest(i.role_ids) AS r(id)
    LEFT JOIN role_remap m ON m.old_id = r.id
    WHERE m.new_id IS NOT NULL OR r.id NOT IN (SELECT id FROM old_template_roles))
WHERE i.role_ids && ARRAY(SELECT id FROM old_template_roles);

-- The old templates go; their scope and permission mappings cascade.
DELETE FROM roles WHERE id IN (SELECT id FROM old_template_roles);

-- ── Organization scopes ─────────────────────────────────────────────────────

CREATE TEMPORARY TABLE domain_scopes ON COMMIT DROP AS
SELECT id FROM organization_scopes
WHERE name IN ('org:patients:read', 'org:patients:write', 'org:appointments:read',
               'org:appointments:write', 'org:prescriptions:write');
DELETE FROM organization_custom_role_scopes WHERE scope_id IN (SELECT id FROM domain_scopes);
DELETE FROM organization_scopes WHERE id IN (SELECT id FROM domain_scopes);

INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
FROM (VALUES
    ('owner', 'org:members:read'), ('owner', 'org:members:write'),
    ('owner', 'org:settings:write'), ('owner', 'org:billing:write'),
    ('owner', 'org:credentials:write'),
    ('admin', 'org:members:read'), ('admin', 'org:members:write'),
    ('admin', 'org:settings:write'), ('admin', 'org:credentials:write'),
    ('member', 'org:members:read')
) AS m(role_name, scope_name)
JOIN roles r ON r.org_type = 'organization' AND r.name = m.role_name
JOIN organization_scopes s ON s.name = m.scope_name
ON CONFLICT DO NOTHING;

-- ── Global roles and permissions ────────────────────────────────────────────

DELETE FROM roles
WHERE org_type IS NULL AND is_system
  AND name IN ('user', 'doctor', 'creator', 'advertiser', 'super_admin', 'support',
               'compliance_officer');

INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
SELECT 'admin', 'Admin', 'Platform administrator', NULL, FALSE, TRUE
WHERE NOT EXISTS (SELECT 1 FROM roles WHERE name = 'admin' AND org_type IS NULL);
UPDATE roles SET description = 'Platform administrator'
WHERE name = 'admin' AND org_type IS NULL AND is_system;

DELETE FROM permissions
WHERE category IN ('healthcare', 'social', 'ads', 'admin', 'platform')
  AND (name LIKE ANY (ARRAY['appointments:%', 'patients:%', 'prescriptions:%', 'schedules:%',
                            'clinic:%', 'tokens:%', 'lab:%', 'video_calls:%', 'social:%',
                            'ads:%', 'admin:%', 'templates:%'])
       OR name IN ('profile:read', 'profile:write', 'notifications:read'));

-- ── Sessions carry the organization's kind ─────────────────────────────────

UPDATE sessions s SET org_type = o.kind
FROM organizations o
WHERE s.org_id = o.id AND s.org_type IS DISTINCT FROM o.kind;
UPDATE sessions SET org_type = NULL WHERE org_id IS NULL AND org_type IS NOT NULL;

-- ── Consents ────────────────────────────────────────────────────────────────

ALTER TABLE consents DROP CONSTRAINT IF EXISTS consents_channel_check;
UPDATE consents SET channel = 'mobile' WHERE channel IN ('health_app', 'doctor_app');
ALTER TABLE consents
    ADD CONSTRAINT consents_channel_check CHECK (channel IN ('web', 'mobile', 'admin', 'import'));

UPDATE consent_notices SET title = 'Your account'
WHERE purpose = 'account' AND title = 'Your Treato account';
DELETE FROM consent_notices n
WHERE n.purpose = 'health_data'
  AND NOT EXISTS (SELECT 1 FROM consents c WHERE c.notice_id = n.id);
