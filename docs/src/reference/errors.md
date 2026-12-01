# Error Codes

Lullaby returns consistent error responses across all endpoints.

## Error Response Format

```json
{
  "error": "error_code",
  "message": "Human-readable description",
  "details": {}  // Optional additional info
}
```

## Authentication Errors

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `invalid_credentials` | 401 | Wrong email or password |
| `account_locked` | 403 | Too many failed login attempts |
| `account_suspended` | 403 | Account suspended by admin |
| `account_deleted` | 403 | Account has been deleted |
| `email_not_verified` | 403 | Email verification required |
| `2fa_required` | 403 | Two-factor authentication needed |
| `invalid_2fa_code` | 401 | Wrong TOTP or backup code |
| `session_expired` | 401 | Session has expired |
| `phone_sign_in_stale` | 403 | A code to a phone number unused for longer than `stale_phone_days`; sign in another way ([Sign-in methods](../concepts/sign-in-methods.md#a-number-unused-for-a-long-time)) |

## Token Errors

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `invalid_token` | 401 | Token is malformed or invalid |
| `token_expired` | 401 | Token has expired |
| `token_revoked` | 401 | Token was revoked |
| `insufficient_scope` | 403 | Token lacks required scope |

## OAuth Errors

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `invalid_client` | 401 | Unknown client_id |
| `invalid_redirect_uri` | 400 | Redirect URI not registered (authorize), or refused at registration (RFC 7591; see [OAuth clients](../advanced/custom-clients.md#redirect-uris)) |
| `invalid_grant` | 400 | Authorization code invalid |
| `invalid_scope` | 400 | Requested scope not allowed |
| `invalid_pkce` | 400 | PKCE verification failed |
| `unsupported_grant_type` | 400 | Grant type not supported |

## Validation Errors

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `invalid_email` | 400 | Email format invalid |
| `weak_password` | 400 | Password doesn't meet requirements |
| `user_exists` | 409 | Email already registered |
| `invalid_request` | 400 | Missing or invalid parameters |

## Rate Limiting

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `rate_limited` | 429 | Too many requests |

Response includes retry information:
```json
{
  "error": "rate_limited",
  "message": "Too many requests",
  "retry_after": 60
}
```

## Server Errors

| Code | HTTP Status | Description |
|------|-------------|-------------|
| `internal_error` | 500 | Unexpected server error |
| `service_unavailable` | 503 | Service temporarily unavailable |
