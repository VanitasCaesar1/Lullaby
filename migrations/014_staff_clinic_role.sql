-- Add "staff" role for clinic org_type with appropriate permissions.
-- Staff members can manage appointments, patients, schedules, fees, and tokens
-- but cannot manage members (invite/remove) or billing.

-- Create the staff role
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
VALUES ('staff', 'Staff', 'General clinic staff member', 'clinic', FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

-- Grant permissions
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'staff' AND r.org_type = 'clinic'
  AND p.name IN (
    'clinic:read', 'clinic:write',
    'clinic:members:read',
    'appointments:read', 'appointments:update', 'appointments:checkin',
    'appointments:create',
    'patients:read', 'patients:search', 'patients:create',
    'schedules:read', 'schedules:write',
    'tokens:read', 'tokens:write'
  )
ON CONFLICT DO NOTHING;
