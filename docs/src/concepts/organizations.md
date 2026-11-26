# Organizations and Roles

Lullaby ships no industry vocabulary. An organization, its roles and its scopes are neutral, and
an operator adds the words its own apps need.

## Kinds

Every organization has a `kind`: `organization` (the default for a root), `department` (the
default for a child) or `team`. The kind is a label for how you structure tenants; it never
changes what a role grants. Organizations nest (`parent_id`), and scopes are inherited downwards:
what a role grants on an organization it grants on every department and team below it.

## The role template

All organizations share one role template (`roles.org_type = 'organization'`):

| Role | Scopes |
|---|---|
| `owner` | `org:members:read`, `org:members:write`, `org:settings:write`, `org:billing:write`, `org:credentials:write` |
| `admin` | `org:members:read`, `org:members:write`, `org:settings:write`, `org:credentials:write` |
| `member` | `org:members:read` |

A member's template roles appear in tokens as `tenants[].roles` and `active_org.role`, and their
scopes as `tenants[].scopes` and `active_org.permissions`. `active_org.org_type` is the
organization's kind.

## Custom roles

An organization's owner or admin defines its own roles as bundles of the scopes its template
roles hold (`docs/ORG_ROLES.md`). A custom role is a scope bundle only: it never appears as a role
name in a token and is never an owner or admin.

## Adding vocabulary

There is no API for template roles, organization scopes or global roles yet. An operator adds
them in the database:

```sql
-- A scope your apps check, and a template role that holds it.
INSERT INTO organization_scopes (name, description) VALUES ('projects:write', 'Edit projects');
INSERT INTO roles (name, display_name, description, org_type, is_default, is_system)
VALUES ('editor', 'Editor', 'Edits projects', 'organization', FALSE, FALSE);
INSERT INTO organization_role_scopes (org_role_id, scope_id)
SELECT r.id, s.id FROM roles r, organization_scopes s
WHERE r.name = 'editor' AND r.org_type = 'organization' AND s.name = 'projects:write';
```

Once a template role holds a scope, organizations can use it in custom roles too.

## Global roles

Global roles (`roles.org_type IS NULL`) are token claims (`global_roles`) for your apps; they
grant nothing in Lullaby's own console. Only `admin` is seeded. Machine clients grant and revoke
them through `PUT /internal/users/:id/global-roles` ([Machine Clients](../advanced/machine-clients.md)).

## Consent channels

A consent record (`POST /account/consents`) names the channel it was given through: `web` or
`mobile` for a person's own consent, `admin` and `import` for staff and migrations. Two notices are
seeded, `account` and `marketing`, with placeholder text; publish your own through
`POST /admin/consent-notices`.
