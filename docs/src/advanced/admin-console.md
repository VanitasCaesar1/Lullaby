# Admin console

The console is the operator's tool: users, organizations, applications, sign-in settings, email and SMS providers,
branding, security, audit, webhooks, log streams, keys and secrets. It lives at `/dashboard` in the same web app as the hosted sign-in, and its API is the
`/admin/*`, `/clients*` and `/metrics` routes.

## The first Owner

Nobody is an Owner on a new deployment, and only an Owner can make others administrators. Sign up with the account
that will run the deployment, then, on the server host:

```bash
lullaby grant-owner you@example.com
```

It runs with the server's configuration and database (the same trust as running SQL against it; it finds
`config.toml` as the server does, so it works from any directory, and in the image from anywhere), promotes the account
with that verified address, records `Admin.User.ConsoleRoleChanged` with the `system` actor `cli`, and exits. The
account must be active, have a verified email address of its own, and not be a minor, waiting for erasure or managed
by an organization. Use the same command to get back in if every Owner is lost.

## Team roles

A console role is `users.role`, one of four, each including the ones below it:

| Role | Can |
|---|---|
| **Owner** | everything, including deleting users, console roles, signing-key rotation, log streams and impersonation |
| **Admin** | manage users, organizations, applications, sign-in settings, email and SMS providers, webhooks |
| **Support** | help people: read accounts, their factors, devices and memberships, unlock an account, send an invitation or a sign-in link, end a session, read the audit log and the privacy queues |
| **Read-only** | read the console |

Each console route names the role it needs (`console_guard::CONSOLE_ROUTE_ROLES`, checked against the router by two
tests, so a new route cannot be left out); a route the table does not know needs Admin. An Owner changes roles with
`PUT /admin/users/:id/role` and cannot demote the last active Owner (`409 last_owner`). The person is told by email
of every change. Console roles are separate from [global roles](../concepts/organizations.md) (which your apps read
from tokens) and from organization roles.

## How the console signs in

The console holds no token. After sign-in the web app sends the token pair once to `POST /web/session`, and the server
turns that session into a browser session: a random secret kept by the browser only as an `HttpOnly`, `__Host-`
cookie and by the server only as a hash. Every console request:

- carries the cookie and passes a same-origin check (`Origin` must be the issuer's origin);
- is refused if it carries an `Authorization` header: a bearer token never opens a console route, except a
  [management key](./management-api.md) (`Bearer lsa_...`), which scripts use instead of the console;
- is refused for a session signed in through an organization's identity provider;
- needs the route's console role.

## Second factor and step-up

- **Administrators need a second factor.** Without an authenticator app or a passkey the console answers
  `403 admin_mfa_required`; a session that was not signed in with one gets `403 admin_mfa_sign_in_required`. The
  enrolment and account routes stay open, so an administrator can always enrol a factor. The session that enrols a
  user-verified passkey, or an authenticator app (its code is verified), records it and keeps the console; other
  sessions of the account sign in again with the factor.
  `ADMIN_MFA_REQUIRED=false` is an emergency switch, not a setting.
- **Destructive actions need a step-up proof** (`console_*` purposes, see [Step-up](../concepts/step-up.md)): deleting
  or suspending a user, deleting a client or an organization, rotating a secret or a signing key, ending sessions,
  removing a factor, changing a role, exporting users, starting or ending an impersonation, saving or removing the
  email or SMS provider, and similar. The console
  asks for the authenticator code or the passkey and sends the proof as `X-Lullaby-Step-Up`.
  `CONSOLE_STEP_UP_REQUIRED=false` turns it off.

## Branding

**Branding** edits the deployment's brand and each app's, with a live preview of the sign-in page; publishing needs
a step-up proof. See [Branding your sign-in](./branding.md).

## Impersonation

An Owner can open a read-only session as another person to see what they see. It is audited from start to end, shown
on the person's activity, time-limited (`[security] impersonation_ttl_secs`), and can be switched off with
`allow_admin_impersonation = false`.

## Deployments

Set `DEPLOYMENT_NAME` to `development` or `production` on each deployment; the console shows it in its header. When you
run two, `PEER_CONSOLE_URL` on each links to the other. Nothing is copied between deployments: each has its own
database, keys and secrets, and API keys and machine-app secrets carry a `live` or `dev` marker that the other refuses.

## Rate limits

Console routes share a per-address budget (30 requests a minute), separate from the public tiers.
