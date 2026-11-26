-- Platform staff roles `support` and `compliance_officer` (identity program W6.2a, 4 Nov 2026).
--
-- The authorization model has them on `platform:treato`, the seat writer and its reconcile own
-- them (crates/api/src/authz_sync.rs PLATFORM_ROLES), and backendgo's admin_staff rows hold
-- them (DEV, 4 Nov 2026: one support, two compliance_officer). They were never seeded as global
-- roles, so `PUT /internal/users/:id/global-roles` refused them as unknown and the reconcile
-- would have deleted their tuples once the writer is on. Granting them stays with the
-- `platform_roles:admin` scope (backendgo) and the admin console.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   DELETE FROM user_global_roles WHERE role_id IN
--     (SELECT id FROM roles WHERE org_type IS NULL AND name IN ('support', 'compliance_officer'));
--   DELETE FROM roles WHERE org_type IS NULL AND name IN ('support', 'compliance_officer');
-- and remove 102 from _sqlx_migrations.

-- `org_type IS NULL` never conflicts on (name, org_type), so the guard is NOT EXISTS.
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
SELECT v.name, v.display_name, v.description, NULL, FALSE, TRUE
FROM (VALUES
    ('support', 'Support', 'Platform support staff'),
    ('compliance_officer', 'Compliance Officer', 'Reviews audit trails and emergency access')
) AS v(name, display_name, description)
WHERE NOT EXISTS (SELECT 1 FROM roles r WHERE r.name = v.name AND r.org_type IS NULL);
