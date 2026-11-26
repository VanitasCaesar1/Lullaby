# Machine Clients

The routes under `/internal/*` are for your own services, not for people: erase an account, spend
a step-up proof, provision organizations and memberships, check an organization's API key, read
the event feed. A service calls them with an access token from the client-credentials grant.

No client id is special. Any **machine client** that holds a route's scope may call it, and
granting the scope is the whole decision.

## Create a machine client

A machine client is an OAuth client that is all three:

- **confidential**: it has a secret;
- **first-party**: an administrator vouches for it (creating one needs a fresh step-up proof);
- **without redirect URIs**: nobody can sign in through it.

Create one in the console, with `POST /clients`, or declare it in `config.toml`:

```toml
[[clients]]
id = "billing-service"
name = "Billing service"
type = "confidential"
secret_env = "BILLING_SERVICE_CLIENT_SECRET"
redirect_uris = []
first_party = true
scopes = ["internal:erase", "events:read"]
```

Give it only the scopes it needs. Removing a scope from the client cuts off its live tokens at once.

## Get a token

```http
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=client_credentials&client_id=billing-service&client_secret=...&scope=internal%3Aerase
```

Leave out `scope` to get every scope the client holds. The token's `aud` is the client id and its
`sub` is the nil UUID: it never stands for a person. Send it as `Authorization: Bearer <token>`.
A route answers `401` when the bearer is not a machine client's token or lacks the route's scope.

## Scopes

Grant a scope to a machine client to open its routes to that client.

| Scope | Opens | Rate limit (per address) |
|-------|-------|--------------------------|
| `internal:erase` | `POST /internal/users/:id/erase`: erase an account now, with an idempotency key; answers the erasure proof | strict internal, 30 a minute |
| `internal:read` | `GET /internal/users/:id/erasure`: the stored erasure proof | strict internal |
| `internal:step_up` | `POST /internal/step-up/consume`: spend a person's step-up proof for one purpose, once | strict internal |
| `users:read` | `GET /internal/users/:id`: the profile (`id`, `status`, `email`, `phone`, their `_verified` flags, `name`, `avatar_url`, times, `global_roles`); never a credential | strict internal |
| `sign_in_links:send` | `POST /internal/sign-in-links`: mail a person the magic link to their own verified address; nothing comes back but `{sent: true}` | strict internal |
| `directory:write` | `POST /internal/organizations`, `PUT` and `DELETE /internal/organizations/:id/members/:user_id`, and the membership reads | directory |
| `directory:read` | `GET /internal/users/:id/memberships`, `POST /internal/users/memberships/bulk` | directory |
| `global_roles:write` | `PUT /internal/users/:id/global-roles`, `POST /internal/users/global-roles/bulk` | directory |
| `api_keys:verify` | `POST /internal/api-keys/verify`: is an organization's API key valid | 600 a minute |
| `events:read` | `GET /internal/events`: every webhook event, optionally one organization | 120 a minute |

`events:read` is also an organization scope: an organization's API key or machine app with it
reads that organization's own feed at `GET /developer/v1/events`.

## The machine directory

Provision organizations and memberships from your own system of record, by id. Every call states
the whole result and is idempotent: repeating it changes nothing and audits nothing.

- `POST /internal/organizations` `{id?, name, slug, kind, parent_id?}` creates an organization.
  `kind` is `organization`, `department` or `team` (see
  [Organizations and roles](../concepts/organizations.md)). Pass your own `id` to keep one key
  across systems. `201 {id}` when created, `200 {id}` when it
  already exists with that name and parent, `409` when the id or slug belongs to another one.
- `PUT /internal/organizations/:id/members/:user_id` `{role, template_roles}` sets the whole
  membership: `role` is `owner`, `admin` or `member`, and `template_roles` names the
  organization's own roles. A missing membership is added as `active`; an existing one keeps its
  status. While the organization's SCIM directory decides its members, `role: owner` is refused
  with `409 directory_authoritative_owner`. The write also removes the member's custom roles that
  carry administrative scopes.
- `DELETE /internal/organizations/:id/members/:user_id` removes it (`204`, also when there was none).
- `GET /internal/users/:id/memberships` answers `{orgs: [{id, kind, role, status,
  template_roles}], global_roles}`; the bulk form takes `{user_ids}` (1 to 500).
- `PUT /internal/users/:id/global-roles` `{add, remove}` grants and revokes **global roles**: the
  roles with no organization type, which tokens carry as `global_roles`. Any global role may be
  named; an unknown one is `400 unknown_role`. Global roles are claims for your apps; they grant
  nothing in this service's console. The bulk form takes `{items: [{user_id, add, remove}]}`
  (1 to 500); each item is applied on its own and answered with its own status.

Bulk items count against a per-client budget of 5,000 a minute. To provision from an
organization's identity provider instead, use SCIM (`docs/SCIM.md`); to let an organization's own
integrations call in, use its API keys and machine apps.

## Audit and logs

Every write is audited with the machine client as the actor and the account or organization as the
target. Reads are not audited. Logs carry the client id and ids, never a name, address or token.
