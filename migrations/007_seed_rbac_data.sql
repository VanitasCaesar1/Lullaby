-- Treato ID: Seed RBAC permissions, roles, and role→permission mappings
-- ~60 permissions across 6 categories, 17 system roles (6 global + 7 clinic + 4 advertiser)

-- ============================================
-- PERMISSIONS
-- ============================================

-- Healthcare permissions
INSERT INTO permissions (name, description, category) VALUES
    ('appointments:create', 'Create new appointments', 'healthcare'),
    ('appointments:read', 'View appointments', 'healthcare'),
    ('appointments:update', 'Update appointment details', 'healthcare'),
    ('appointments:cancel', 'Cancel appointments', 'healthcare'),
    ('appointments:checkin', 'Check in patients', 'healthcare'),
    ('appointments:start', 'Start consultations', 'healthcare'),
    ('appointments:complete', 'Complete consultations', 'healthcare'),
    ('patients:read', 'View patient list', 'healthcare'),
    ('patients:search', 'Search patients', 'healthcare'),
    ('patients:create', 'Register new patients', 'healthcare'),
    ('patients:read_emr', 'View electronic medical records', 'healthcare'),
    ('patients:write_emr', 'Write to electronic medical records', 'healthcare'),
    ('prescriptions:create', 'Create prescriptions', 'healthcare'),
    ('prescriptions:read', 'View prescriptions', 'healthcare'),
    ('prescriptions:update', 'Update prescriptions', 'healthcare'),
    ('schedules:read', 'View schedules', 'healthcare'),
    ('schedules:write', 'Create/update schedules', 'healthcare'),
    ('clinic:read', 'View clinic information', 'healthcare'),
    ('clinic:write', 'Update clinic settings', 'healthcare'),
    ('clinic:members:read', 'View clinic members', 'healthcare'),
    ('clinic:members:write', 'Manage clinic members (invite/remove)', 'healthcare'),
    ('clinic:billing:read', 'View clinic billing', 'healthcare'),
    ('clinic:billing:write', 'Manage clinic billing', 'healthcare'),
    ('tokens:read', 'View patient tokens/queue', 'healthcare'),
    ('tokens:write', 'Manage patient tokens/queue', 'healthcare'),
    ('lab:orders:create', 'Create lab orders', 'healthcare'),
    ('lab:orders:read', 'View lab orders', 'healthcare'),
    ('lab:results:read', 'View lab results', 'healthcare'),
    ('lab:results:write', 'Enter lab results', 'healthcare'),
    ('video_calls:create', 'Initiate video calls', 'healthcare'),
    ('video_calls:join', 'Join video calls', 'healthcare')
ON CONFLICT (name) DO NOTHING;

-- Social permissions
INSERT INTO permissions (name, description, category) VALUES
    ('social:post:create', 'Create social posts', 'social'),
    ('social:post:read', 'View social posts', 'social'),
    ('social:post:delete', 'Delete own social posts', 'social'),
    ('social:reel:create', 'Create reels', 'social'),
    ('social:reel:read', 'View reels', 'social'),
    ('social:story:create', 'Create stories', 'social'),
    ('social:story:read', 'View stories', 'social'),
    ('social:comment:create', 'Post comments', 'social'),
    ('social:comment:delete', 'Delete own comments', 'social'),
    ('social:like', 'Like content', 'social'),
    ('social:follow', 'Follow users', 'social'),
    ('social:report', 'Report content', 'social'),
    ('social:channel:create', 'Create video channels', 'social'),
    ('social:channel:manage', 'Manage own video channels', 'social'),
    ('social:video:upload', 'Upload long-form videos', 'social')
ON CONFLICT (name) DO NOTHING;

-- Ads permissions
INSERT INTO permissions (name, description, category) VALUES
    ('ads:campaigns:read', 'View ad campaigns', 'ads'),
    ('ads:campaigns:write', 'Create/update ad campaigns', 'ads'),
    ('ads:campaigns:delete', 'Delete ad campaigns', 'ads'),
    ('ads:creatives:read', 'View ad creatives', 'ads'),
    ('ads:creatives:write', 'Upload/manage ad creatives', 'ads'),
    ('ads:audiences:read', 'View saved audiences', 'ads'),
    ('ads:audiences:write', 'Create/manage audiences', 'ads'),
    ('ads:wallet:read', 'View wallet balance and transactions', 'ads'),
    ('ads:wallet:write', 'Add funds to wallet', 'ads'),
    ('ads:analytics:read', 'View campaign analytics', 'ads')
ON CONFLICT (name) DO NOTHING;

-- Admin permissions
INSERT INTO permissions (name, description, category) VALUES
    ('admin:users:read', 'View all users', 'admin'),
    ('admin:users:write', 'Manage users (ban, verify)', 'admin'),
    ('admin:doctors:read', 'View all doctors', 'admin'),
    ('admin:doctors:write', 'Manage doctors (verify, approve)', 'admin'),
    ('admin:hospitals:read', 'View all hospitals', 'admin'),
    ('admin:hospitals:write', 'Manage hospitals', 'admin'),
    ('admin:ads:read', 'View all ad campaigns', 'admin'),
    ('admin:ads:write', 'Manage ad campaigns (approve, reject)', 'admin'),
    ('admin:moderation:read', 'View moderation queue', 'admin'),
    ('admin:moderation:write', 'Take moderation actions', 'admin'),
    ('admin:analytics:read', 'View platform analytics', 'admin'),
    ('admin:billing:read', 'View platform billing', 'admin'),
    ('admin:billing:write', 'Manage platform billing', 'admin'),
    ('admin:impersonate', 'Impersonate other users', 'admin'),
    ('admin:all', 'Super admin — all permissions', 'admin')
ON CONFLICT (name) DO NOTHING;

-- Platform permissions (cross-cutting)
INSERT INTO permissions (name, description, category) VALUES
    ('profile:read', 'View own profile', 'platform'),
    ('profile:write', 'Update own profile', 'platform'),
    ('notifications:read', 'View notifications', 'platform'),
    ('templates:read', 'View medical templates', 'platform'),
    ('templates:write', 'Create/update medical templates', 'platform'),
    ('templates:publish', 'Publish templates to D2D feed', 'platform')
ON CONFLICT (name) DO NOTHING;

-- ============================================
-- ROLES
-- ============================================

-- Global roles (org_type = NULL)
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('user', 'User', 'Default role for all authenticated users', NULL, TRUE, TRUE),
    ('doctor', 'Doctor', 'Verified medical professional', NULL, FALSE, TRUE),
    ('creator', 'Creator', 'Verified wellness content creator', NULL, FALSE, TRUE),
    ('advertiser', 'Advertiser', 'Approved advertiser', NULL, FALSE, TRUE),
    ('admin', 'Admin', 'Platform administrator', NULL, FALSE, TRUE),
    ('super_admin', 'Super Admin', 'Full platform access', NULL, FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- Clinic/Hospital org roles
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('owner', 'Clinic Owner', 'Full clinic access', 'clinic', FALSE, TRUE),
    ('admin', 'Clinic Admin', 'Clinic administration', 'clinic', FALSE, TRUE),
    ('doctor', 'Doctor', 'Doctor within clinic', 'clinic', TRUE, TRUE),
    ('nurse', 'Nurse', 'Nursing staff', 'clinic', FALSE, TRUE),
    ('receptionist', 'Receptionist', 'Front desk staff', 'clinic', FALSE, TRUE),
    ('lab_tech', 'Lab Technician', 'Laboratory staff', 'clinic', FALSE, TRUE),
    ('pharmacist', 'Pharmacist', 'Pharmacy staff', 'clinic', FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- Advertiser org roles
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system) VALUES
    ('owner', 'Account Owner', 'Full advertiser account access', 'advertiser_org', FALSE, TRUE),
    ('campaign_manager', 'Campaign Manager', 'Manage campaigns and creatives', 'advertiser_org', TRUE, TRUE),
    ('analyst', 'Analyst', 'View-only analytics access', 'advertiser_org', FALSE, TRUE),
    ('billing_admin', 'Billing Admin', 'Manage wallet and billing', 'advertiser_org', FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- ============================================
-- ROLE → PERMISSION MAPPINGS
-- ============================================

-- Global: user role (every authenticated user gets these)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'user' AND r.org_type IS NULL
  AND p.name IN (
    'profile:read', 'profile:write', 'notifications:read',
    'social:post:read', 'social:reel:read', 'social:story:read',
    'social:comment:create', 'social:comment:delete', 'social:like',
    'social:follow', 'social:report',
    'appointments:create', 'appointments:read', 'appointments:cancel',
    'video_calls:join'
  )
ON CONFLICT DO NOTHING;

-- Global: doctor role (inherits user + adds medical permissions)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'doctor' AND r.org_type IS NULL
  AND p.name IN (
    'profile:read', 'profile:write', 'notifications:read',
    'social:post:create', 'social:post:read', 'social:post:delete',
    'social:reel:create', 'social:reel:read',
    'social:story:create', 'social:story:read',
    'social:comment:create', 'social:comment:delete', 'social:like',
    'social:follow', 'social:report',
    'social:channel:create', 'social:channel:manage', 'social:video:upload',
    'appointments:read', 'appointments:update', 'appointments:start', 'appointments:complete',
    'patients:read', 'patients:search', 'patients:read_emr', 'patients:write_emr',
    'prescriptions:create', 'prescriptions:read', 'prescriptions:update',
    'schedules:read', 'schedules:write',
    'templates:read', 'templates:write', 'templates:publish',
    'video_calls:create', 'video_calls:join',
    'lab:orders:create', 'lab:orders:read', 'lab:results:read'
  )
ON CONFLICT DO NOTHING;

-- Global: creator role
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'creator' AND r.org_type IS NULL
  AND p.name IN (
    'profile:read', 'profile:write', 'notifications:read',
    'social:post:create', 'social:post:read', 'social:post:delete',
    'social:reel:create', 'social:reel:read',
    'social:story:create', 'social:story:read',
    'social:comment:create', 'social:comment:delete', 'social:like',
    'social:follow', 'social:report',
    'social:channel:create', 'social:channel:manage', 'social:video:upload'
  )
ON CONFLICT DO NOTHING;

-- Global: advertiser role
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'advertiser' AND r.org_type IS NULL
  AND p.name IN (
    'profile:read', 'profile:write', 'notifications:read',
    'ads:campaigns:read', 'ads:campaigns:write', 'ads:campaigns:delete',
    'ads:creatives:read', 'ads:creatives:write',
    'ads:audiences:read', 'ads:audiences:write',
    'ads:wallet:read', 'ads:wallet:write',
    'ads:analytics:read'
  )
ON CONFLICT DO NOTHING;

-- Global: admin role
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'admin' AND r.org_type IS NULL
  AND p.name IN (
    'profile:read', 'profile:write', 'notifications:read',
    'admin:users:read', 'admin:users:write',
    'admin:doctors:read', 'admin:doctors:write',
    'admin:hospitals:read', 'admin:hospitals:write',
    'admin:ads:read', 'admin:ads:write',
    'admin:moderation:read', 'admin:moderation:write',
    'admin:analytics:read',
    'admin:billing:read', 'admin:billing:write',
    'admin:impersonate'
  )
ON CONFLICT DO NOTHING;

-- Global: super_admin role (gets admin:all which bypasses all checks)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'super_admin' AND r.org_type IS NULL
  AND p.name = 'admin:all'
ON CONFLICT DO NOTHING;

-- ============================================
-- CLINIC ORG ROLE MAPPINGS
-- ============================================

-- Clinic: owner (full clinic access)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'owner' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read', 'clinic:write',
    'clinic:members:read', 'clinic:members:write',
    'clinic:billing:read', 'clinic:billing:write',
    'appointments:read', 'appointments:update', 'appointments:checkin',
    'appointments:start', 'appointments:complete',
    'patients:read', 'patients:search', 'patients:create',
    'patients:read_emr', 'patients:write_emr',
    'prescriptions:create', 'prescriptions:read', 'prescriptions:update',
    'schedules:read', 'schedules:write',
    'tokens:read', 'tokens:write',
    'lab:orders:create', 'lab:orders:read', 'lab:results:read', 'lab:results:write',
    'video_calls:create', 'video_calls:join'
  )
ON CONFLICT DO NOTHING;

-- Clinic: admin
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'admin' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read', 'clinic:write',
    'clinic:members:read', 'clinic:members:write',
    'clinic:billing:read',
    'appointments:read', 'appointments:update', 'appointments:checkin',
    'patients:read', 'patients:search', 'patients:create',
    'schedules:read', 'schedules:write',
    'tokens:read', 'tokens:write'
  )
ON CONFLICT DO NOTHING;

-- Clinic: doctor
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'doctor' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read',
    'appointments:read', 'appointments:update',
    'appointments:start', 'appointments:complete',
    'patients:read', 'patients:search',
    'patients:read_emr', 'patients:write_emr',
    'prescriptions:create', 'prescriptions:read', 'prescriptions:update',
    'schedules:read', 'schedules:write',
    'tokens:read',
    'lab:orders:create', 'lab:orders:read', 'lab:results:read',
    'video_calls:create', 'video_calls:join'
  )
ON CONFLICT DO NOTHING;

-- Clinic: nurse
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'nurse' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read',
    'appointments:read', 'appointments:checkin',
    'patients:read', 'patients:search',
    'patients:read_emr',
    'prescriptions:read',
    'tokens:read', 'tokens:write',
    'lab:orders:read', 'lab:results:read'
  )
ON CONFLICT DO NOTHING;

-- Clinic: receptionist
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'receptionist' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read',
    'appointments:read', 'appointments:checkin', 'appointments:create',
    'patients:read', 'patients:search', 'patients:create',
    'schedules:read',
    'tokens:read', 'tokens:write'
  )
ON CONFLICT DO NOTHING;

-- Clinic: lab_tech
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'lab_tech' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read',
    'patients:read',
    'lab:orders:read', 'lab:results:read', 'lab:results:write'
  )
ON CONFLICT DO NOTHING;

-- Clinic: pharmacist
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'pharmacist' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read',
    'patients:read',
    'prescriptions:read'
  )
ON CONFLICT DO NOTHING;

-- ============================================
-- ADVERTISER ORG ROLE MAPPINGS
-- ============================================

-- Advertiser: owner (full access)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'owner' AND r.org_type = 'advertiser_org'
  AND p.name IN (
    'ads:campaigns:read', 'ads:campaigns:write', 'ads:campaigns:delete',
    'ads:creatives:read', 'ads:creatives:write',
    'ads:audiences:read', 'ads:audiences:write',
    'ads:wallet:read', 'ads:wallet:write',
    'ads:analytics:read'
  )
ON CONFLICT DO NOTHING;

-- Advertiser: campaign_manager
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'campaign_manager' AND r.org_type = 'advertiser_org'
  AND p.name IN (
    'ads:campaigns:read', 'ads:campaigns:write',
    'ads:creatives:read', 'ads:creatives:write',
    'ads:audiences:read', 'ads:audiences:write',
    'ads:analytics:read'
  )
ON CONFLICT DO NOTHING;

-- Advertiser: analyst (read-only)
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'analyst' AND r.org_type = 'advertiser_org'
  AND p.name IN (
    'ads:campaigns:read',
    'ads:creatives:read',
    'ads:audiences:read',
    'ads:analytics:read'
  )
ON CONFLICT DO NOTHING;

-- Advertiser: billing_admin
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id FROM roles r, permissions p
WHERE r.name = 'billing_admin' AND r.org_type = 'advertiser_org'
  AND p.name IN (
    'ads:wallet:read', 'ads:wallet:write',
    'ads:analytics:read'
  )
ON CONFLICT DO NOTHING;
