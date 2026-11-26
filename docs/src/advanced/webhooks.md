# Webhooks

Lullaby tells your services what happened through signed HTTP POSTs. Every hook event comes from an audit event after
it commits, so a webhook never reports something the audit log does not hold.

There are two kinds:

- **Platform webhooks**, managed in the console (**Webhooks**, `/admin/webhooks`), receive any of the events below for
  the whole deployment. They are the operator's integration with their own backend.
- **Organization webhooks**, managed by an organization's owner or admin, receive that organization's events only. See
  "Webhooks for an organization" in the [developer guide](../guides/developer-guide.md#webhooks-for-an-organization).

The [events API](../guides/developer-guide.md#events-api) serves the same events as a feed you poll.

## Events

| Event | When |
|---|---|
| `PostRegister`, `PostSignIn`, `PostResetPassword` | an account was created, a sign-in finished, a password was reset |
| `User.Created`, `User.Deleted`, `User.Data.Updated` | account lifecycle and profile changes |
| `User.SuspensionStatus.Updated` | suspended or reactivated |
| `User.Mfa.Updated`, `User.Passkey.Added`, `User.Passkey.Removed` | factor changes |
| `Session.Revoked` | a session ended by revocation |
| `Organization.Created`, `Organization.Data.Updated` | organization lifecycle |
| `Organization.Membership.Updated` | members joined, left or changed roles (including directory sync seat changes) |
| `Organization.Invitation.Created`, `Organization.Invitation.Accepted` | invitations |
| `Application.Created`, `Application.Secret.Rotated` | OAuth clients |
| `SignInExperience.Updated` | sign-in settings changed |
| `Identifier.Lockout`, `Message.RateLimited` | protection events |
| `Security.Alert` | a security alert for an account, an organization or the operators ([Abuse protection](protection.md#security-alerts)) |

`GET /admin/webhooks/events` lists them.

## Managing platform webhooks

| Route | What it does |
|---|---|
| `GET /admin/webhooks`, `POST /admin/webhooks` | list; create `{url, events, include_pii?, enabled?, description?}`; the signing secret (`whsec_...`) is shown once |
| `GET`, `PATCH`, `DELETE /admin/webhooks/:id` | read, change, delete |
| `POST /admin/webhooks/:id/rotate-secret` | a new secret, shown once |
| `POST /admin/webhooks/:id/test` | one signed test delivery, now |
| `GET /admin/webhooks/:id/deliveries` | recent deliveries and their outcomes |
| `POST /admin/webhooks/:id/deliveries/:delivery_id/replay` | queue a delivery again (rebuilt from the audit row) |

## Payload

```json
{
  "event": "User.Created",
  "created_at": "2026-01-01T12:00:00Z",
  "actor": {"type": "user", "id": "..."},
  "targets": [{"type": "user", "id": "..."}],
  "organization_id": null,
  "metadata": {},
  "audit_id": "...",
  "request_id": "..."
}
```

The payload is built from the audit event, never from its free text. Names, email addresses, phone numbers, IP
addresses and user agents are present only when the hook was created with `include_pii: true`.

## Verifying a delivery

Deliveries follow [Standard Webhooks](https://www.standardwebhooks.com/):

- `webhook-id`: the delivery id, stable across retries (deduplicate on it);
- `webhook-timestamp`: unix seconds of this attempt (reject old ones);
- `webhook-signature`: `v1,<base64(HMAC-SHA256(key, "{id}.{timestamp}.{body}"))>`, where `key` is the base64-decoded
  part of the secret after `whsec_`.

Any Standard Webhooks library verifies them. `X-Lullaby-Signature`, `X-Lullaby-Event` and `X-Lullaby-Delivery` are
also sent for older receivers and will be removed; do not build on them.

## Delivery

A `2xx` answer is delivered. Anything else is retried after 1 minute, 5 minutes, 30 minutes, 2 hours, 6 hours and
24 hours (with jitter), then marked failed. Redirects are not followed. Delivery records are kept 30 days by default
(retention class `webhook_deliveries`).
