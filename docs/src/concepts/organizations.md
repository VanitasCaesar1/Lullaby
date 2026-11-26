# Organizations and Roles

Lullaby ships no industry vocabulary. An organization, its roles and its scopes are neutral, and
an operator adds the words its own apps need.

## Kinds

Every organization has a `kind`: `organization` (the default for a root), `department` (the
default for a child) or `team`. The kind is a label for how you structure tenants; it never
changes what a role grants. Organizations nest (`parent_id`), and scopes are inherited downwards:
what a role grants on an organization it grants on every department and team below it.

## The role template

All organizations share one role template (`roles.org_type = 'organization'`), whatever their
kind. It ships with three roles; an operator adds roles and scopes to it (see
[Managing roles and scopes](#managing-roles-and-scopes)):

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

## Managing roles and scopes

Global roles, organization scopes and the role template are managed in the console under
**Roles and scopes**, or through the admin API below. Reading needs the console Read-only role.
Every change needs the console Admin role and a step-up proof for
`console_access_catalog_change`, sent in the step-up header. Every change is audited
(`AccessCatalog.GlobalRole.*`, `AccessCatalog.Scope.*`, `AccessCatalog.TemplateRole.*`).

| Route | What it does |
|---|---|
| `GET /admin/organization-scopes` | Every scope, with `built_in`, the template `roles` holding it and how many `custom_roles` carry it |
| `POST /admin/organization-scopes` | `{name, description?}`. A name is lowercase words joined by colons (`projects:write`); `org:` names are reserved for Lullaby |
| `PUT /admin/organization-scopes/:name` | `{description}` |
| `DELETE /admin/organization-scopes/:name` | Removes the scope, and template roles that hold it lose it. Refused for the five built-in scopes (`409 built_in`) and while a custom role carries it (`409 scope_in_use`) |
| `GET /admin/organization-roles` | The template roles, each with `scopes`, `holders` (seats) and `built_in` |
| `POST /admin/organization-roles` | `{name, display_name, description?, scopes}`. A name is 2 to 40 lowercase letters, digits, `-` or `_`; names starting with `custom` are reserved |
| `PUT /admin/organization-roles/:name` | `{display_name?, description?, scopes?}`. `scopes` replaces the whole set. The answer lists the scopes `added` and `removed` |
| `DELETE /admin/organization-roles/:name` | Refused for `owner`, `admin` and `member` (`409 built_in`), and while anything uses the role (`409 role_in_use`, see below) |

For example, a scope your apps check and a template role that holds it:

```http
POST /admin/organization-scopes
{"name": "projects:write", "description": "Edit projects"}

POST /admin/organization-roles
{"name": "editor", "display_name": "Editor", "scopes": ["org:members:read", "projects:write"]}
```

Once a template role holds a scope, organizations can use it in custom roles too.

The rules that keep organizations working:

- **Built-in rows stay.** `owner`, `admin` and `member`, and the five `org:` scopes, cannot be
  deleted; Lullaby's own routes check them by name. Their display name, description and (except
  for `owner`) scopes can change.
- **`owner` keeps every built-in scope** (`409 owner_scope_required`), so every organization can
  always be managed by its owner.
- **Nothing in use is deleted.** A template role is refused while a seat holds it or an auto-join
  rule, a directory group mapping or a pending invitation names it (`409 role_in_use` with
  `holders` and `references`). Take those away first; deleting never takes a role from anyone.
- **Custom roles keep their scopes.** A scope a custom role carries cannot be deleted, and the
  last template role holding it cannot drop it or be deleted (`409 scope_in_use`).
- **No new administrative power through a delegation.** An administrative scope
  (`org:members:write`, `org:settings:write`, `org:billing:write`, `org:credentials:write`) cannot
  be added to a role a directory group mapping or a pending invitation hands out
  (`409 role_delegated`): those were checked against the role's scopes when they were made.
- **Tokens follow.** A change to a role's scopes applies to every holder in every organization;
  their `authz_version` is bumped so a gateway knows their tokens' scopes are stale.

## Global roles

Global roles (`roles.org_type IS NULL`) are token claims (`global_roles`) for your apps; they
grant nothing in Lullaby's own console. Only `admin` is seeded. Machine clients grant and revoke
them through `PUT /internal/users/:id/global-roles` ([Machine Clients](../advanced/machine-clients.md)).

| Route | What it does |
|---|---|
| `GET /admin/global-roles` | Every global role, with `holders` (accounts) and `built_in` |
| `POST /admin/global-roles` | `{name, display_name?, description?}`; the display name defaults to the name |
| `PUT /admin/global-roles/:name` | `{display_name?, description?}`. The name is what tokens carry and never changes |
| `DELETE /admin/global-roles/:name` | Refused for `admin` (`409 built_in`) and while an account holds the role (`409 role_in_use` with `holders`): revoke it first |

## Consent channels

A consent record (`POST /account/consents`) names the channel it was given through: `web` or
`mobile` for a person's own consent, `admin` and `import` for staff and migrations. Two notices are
seeded, `account` and `marketing`, with placeholder text; publish your own through
`POST /admin/consent-notices`.
