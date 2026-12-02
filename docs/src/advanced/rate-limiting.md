# Rate limiting

Public routes are limited per client address in fixed windows. Counts live in the cache (`rl:<tier>:<client>:<window>`),
so they hold across restarts and replicas; if the cache is unreachable each tier falls back to an in-process counter.
Production refuses to start without a cache URL.

## Tiers

| Tier | Routes | Limit per address |
|---|---|---|
| `auth` | `/login*`, `/register*` | 10 a minute |
| `otp` | `/phone/otp/request`, `*/otp/send`, `/reset-password/initiate` | 5 a minute (per-number SMS budgets apply as well) |
| `lookup` | `/identify`, `/password/reset/request`, `/recovery/initiate`, `/recovery/send` | 20 a minute |
| `token` | `/token`, `/refresh` and other token routes | 30 a minute |
| `sso` | SSO start, SAML ACS, OIDC callback, `/sso/handoff` | 120 a minute, plus 1,200 a minute per organization |
| `general` | every other public route | 60 a minute |

Other budgets: console routes 30 a minute per address; `/internal/*` routes have their own tiers (see
[Machine clients](machine-clients.md)); SCIM 600 a minute per token and 1,200 per directory; an organization machine
app's bad credentials at `/token` 10 in 15 minutes per client and address.

## When a limit is hit

The answer is `429 Too Many Requests` with the usual error body and a `Retry-After` header (seconds until the window
ends):

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 37

{"error": "rate_limited", "message": "Too many requests", "retry_after": 37}
```

`retry_after` and `Retry-After` are the same number. Clients should wait that long; the TypeScript client exposes it
as `retryAfterSeconds`. Branch on `error`, not on `message`.

Some throttles have a code of their own, with the same body and the same `retry_after`:

| Code | Meaning |
|---|---|
| `setup_link_locked` | Too many wrong codes on a setup link; it is locked for a while |
| `setup_link_issue_limit` | Too many setup links issued today |
| `sso_test_budget` | The hourly budget of SSO test sign-ins is spent |
| `sp_key_rate_limited` | Too many SP key changes for an organization this hour |

A second-factor challenge burned by wrong answers is `429 mfa_attempts_exceeded`; sign in again (no `retry_after`).
A rejected request that left a layer without a body (a rate limit from middleware) is given its code too, so every
`429` has a body. The full list is on [Error codes](../reference/errors.md).

```javascript
async function withRetry(doRequest) {
  const res = await doRequest();
  if (res.status !== 429) return res;
  const wait = Number(res.headers.get('Retry-After') ?? 60);
  await new Promise((r) => setTimeout(r, wait * 1000));
  return doRequest();
}
```

## Addresses behind a proxy

The client address is read from forwarding headers only from a trusted proxy (`TRUSTED_PROXY_CIDRS`); see
[Abuse protection](protection.md#trusted-proxies). Without that, every request seems to come from the proxy and shares
one budget.

A lockout is `403 account_locked` on password sign-in and `429 rate_limited` on `/login/phone`, each with `retry_after`.
Lockouts, captcha and stuffing detection are on [Abuse protection](protection.md).
