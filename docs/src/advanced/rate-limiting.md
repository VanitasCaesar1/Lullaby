# Rate Limiting

Treato ID implements rate limiting to prevent abuse.

## Default Limits

| Endpoint | Limit | Window |
|----------|-------|--------|
| `/login` | 5 attempts | 15 minutes |
| `/register` | 10 requests | 1 hour |
| `/password/reset/request` | 5 requests | 1 hour |
| `/email/resend` | 3 requests | 1 hour |
| General API | 100 requests | 1 minute |

## Rate Limit Response

When rate limited, you receive:

```http
HTTP/1.1 429 Too Many Requests
Retry-After: 60

{
  "error": "rate_limited",
  "message": "Too many requests",
  "retry_after": 60
}
```

## Rate Limit Headers

Responses include rate limit info:

```http
X-RateLimit-Limit: 100
X-RateLimit-Remaining: 95
X-RateLimit-Reset: 1699900060
```

## Account Lockout

After 5 failed login attempts:
- Account locked for 15 minutes
- Lockout duration increases with repeated failures
- Admin can unlock via `/admin/users/:id/unlock`

## IP-Based Limiting

Rate limits apply per IP address:
- Prevents distributed attacks
- Shared IPs may hit limits faster

## Handling Rate Limits

```javascript
async function fetchWithRetry(url, options, maxRetries = 3) {
  for (let i = 0; i < maxRetries; i++) {
    const response = await fetch(url, options);
    
    if (response.status === 429) {
      const retryAfter = response.headers.get('Retry-After') || 60;
      await sleep(retryAfter * 1000);
      continue;
    }
    
    return response;
  }
  throw new Error('Rate limited');
}
```

## Configuration

Adjust limits in `config.toml`:

```toml
[security]
max_login_attempts = 5
lockout_duration_secs = 900
```
