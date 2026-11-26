-- An `admin` role in the `advertiser_org` template, the template every `company` organization uses
-- (ORG_TEMPLATE_SQL in crates/storage/src/organizations.rs). Identity program W6.2a, 4 Nov 2026.
--
-- backendgo's enterprises (hospital groups) are `company` organizations since the seat cut-over,
-- and an enterprise has admins: the authorization model's `enterprise#admin` opens
-- can_manage_network, can_manage_roles, can_manage_settings and can_view_billing. Without the
-- role, `PUT /internal/organizations/:id/members/:user_id` with `role: admin` on a company failed
-- ("template advertiser_org has no admin role"), so no enterprise admin could be invited and no
-- ownership transfer could demote the previous owner.
--
-- The admin gets the owner's management scopes except billing (the model keeps
-- can_manage_billing for the owner): members, settings and credentials (as migration 080 gives
-- every template's admin). Nobody holds it until someone is given it, so existing advertiser
-- organizations are unchanged.
--
-- Rollback note (manual; migrations are append-only): roll the code back first, then
--   DELETE FROM roles WHERE org_type = 'advertiser_org' AND name = 'admin';  -- cascades to scopes
-- and remove 103 from _sqlx_migrations. Members holding it lose it.

INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
VALUES ('admin', 'Admin', 'Manage members and settings; no billing', 'advertiser_org', FALSE, TRUE)
ON CONFLICT (name, org_type) DO NOTHING;

INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id
FROM roles r
JOIN organization_scopes s
  ON s.name IN ('org:members:read', 'org:members:write', 'org:settings:write', 'org:credentials:write')
WHERE r.org_type = 'advertiser_org' AND r.name = 'admin'
ON CONFLICT DO NOTHING;
