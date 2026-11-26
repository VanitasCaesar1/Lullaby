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

The answer is `429 Too Many Requests` with a `Retry-After` header (seconds until the window ends) and no body.
Clients should wait that long; the TypeScript client exposes it as `retryAfterSeconds`.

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

Lockouts, captcha and stuffing detection are on [Abuse protection](protection.md).
