-- The clinic "staff" seat (front desk) could not open the lab board: the board
-- needs lab:orders:read, which only doctor, nurse, lab_tech and (legacy)
-- receptionist roles held, and the backend used to ask for patients:read_emr.
--
-- Grant the narrow permission only. Deliberately NOT granted: patients:read_emr,
-- patients:write_emr, lab:results:read, lab:results:write, lab:orders:create.
-- Moving a specimen (collected/sent) is allowed by the backend through its own
-- role policy table (staff_role_action_defaults.collect_specimen), not by a JWT
-- write permission.
--
-- Idempotent. Tokens issued before this migration pick the permission up on next
-- refresh.

INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'staff' AND r.org_type = 'clinic'
  AND p.name = 'lab:orders:read'
ON CONFLICT DO NOTHING;

-- The legacy receptionist seat gets the same board read for the same reason.
INSERT INTO role_permissions (role_id, permission_id)
SELECT r.id, p.id
FROM roles r, permissions p
WHERE r.name = 'receptionist' AND r.org_type = 'clinic'
  AND p.name = 'lab:orders:read'
ON CONFLICT DO NOTHING;
