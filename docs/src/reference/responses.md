# API Response Formats

Standard response formats used across Lullaby API.

## Success Responses

### Single Resource

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "name": "John Doe",
  "created_at": "2024-01-15T10:00:00Z"
}
```

### Collection

```json
{
  "items": [...],
  "total": 150,
  "limit": 50,
  "offset": 0
}
```

### Action Result

```json
{
  "message": "Operation completed successfully"
}
```

## Token Response

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "token_type": "Bearer",
  "expires_in": 900,
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "id_token": "eyJhbGciOiJSUzI1NiIs...",
  "scope": "openid profile email"
}
```

## Errors

Every route answers every error in one shape:

```json
{ "error": "account_locked", "message": "This account is locked for 120 seconds.", "retry_after": 120 }
```

- `error` is a stable code. Its meaning never changes, and its HTTP status is fixed by the code. Branch on it.
- `message` is English, for logs and developers. Never branch on it, and don't show it to people.
- `retry_after` (seconds) appears on throttles and lockouts, together with the `Retry-After` header.

This covers the hosted sign-in routes, the account routes, the management API and the console. A refusal that left
a middleware layer without a body gets its code too, for example `{"error":"unauthorized","message":"Unauthorized"}`
(also `forbidden`, `not_found`, and `rate_limited` with `retry_after`). A server error is always
`{"error":"internal_error","message":"Internal error"}`; the cause is only in the logs.

Wrong or expired one-time codes are `400 invalid_code` and `400 code_expired`. A lockout is `403 account_locked` on
password sign-in and `429 rate_limited` on `/login/phone`. See [Error codes](errors.md) for every code and
[Rate limiting](../advanced/rate-limiting.md) for the 429 body.

**Exceptions**, which keep their own shape:

- OAuth endpoints (`/token`, `/par`, introspection, revocation, dynamic registration) answer RFC 6749's
  `{"error": "...", "error_description": "..."}`.
- SCIM (`/scim/v2/*`) answers RFC 7644's error shape.
- `/v1/security/*` answers a nested `{"error": {"code": "...", "message": "..."}}`; changing it under `/v1` would
  break the promise its version makes.

## Date/Time Format

All timestamps use ISO 8601 format in UTC:

```
2024-01-15T10:30:00Z
```

## Pagination

Endpoints returning lists support:

| Parameter | Description | Default |
|-----------|-------------|---------|
| `limit` | Items per page | 20 |
| `offset` | Starting position | 0 |

## HTTP Status Codes

| Code | Meaning |
|------|---------|
| 200 | Success |
| 201 | Created |
| 204 | No Content (success, no body) |
| 400 | Bad Request |
| 401 | Unauthorized |
| 403 | Forbidden |
| 404 | Not Found |
| 409 | Conflict |
| 410 | Gone |
| 503 | Service Unavailable |
| 429 | Too Many Requests |
| 500 | Internal Server Error |
