# Authentication Flow

Lullaby uses JWT (JSON Web Tokens) for stateless authentication with refresh token rotation for security.

## How It Works

```
┌─────────┐                              ┌─────────┐
│  Client │                              │  Lullaby │
└────┬────┘                              └────┬────┘
     │                                        │
     │  1. POST /login (email, password)      │
     │───────────────────────────────────────>│
     │                                        │
     │  2. Returns access_token + refresh_token
     │<───────────────────────────────────────│
     │                                        │
     │  3. GET /profile (Bearer access_token) │
     │───────────────────────────────────────>│
     │                                        │
     │  4. Returns user data                  │
     │<───────────────────────────────────────│
     │                                        │
     │  5. POST /refresh (refresh_token)      │
     │───────────────────────────────────────>│
     │                                        │
     │  6. Returns new access_token           │
     │<───────────────────────────────────────│
```

## Token Types

### Access Token
- **Format**: JWT, RS256-signed with the key published in the JWKS
- **Lifetime**: 15 minutes (configurable)
- **Usage**: Include in `Authorization: Bearer <token>` header
- **Contains**: User ID, email, issued/expiry times

```json
{
  "sub": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "iat": 1699900000,
  "exp": 1699900900
}
```

### Refresh Token
- **Format**: Opaque string (hashed in database)
- **Lifetime**: 30 days (configurable)
- **Usage**: Exchange for new access token
- **Rotation**: New refresh token issued on each use

## Registration

Sign-up proves the address before an account exists: `POST /register/email/start` mails a code, `verify` checks it,
`password` sets the password (checked against `[password_policy]` and, by default, known breaches), and `complete`
creates the account and its first session. See [Sign-in and sign-up](../api/authentication.md#sign-up-with-email).
Passwords are hashed with Argon2id.

## Login

```bash
curl -X POST http://localhost:3005/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "SecurePassword123!"
  }'
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

## Using Access Tokens

Include the token in the Authorization header:

```bash
curl http://localhost:3005/profile \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..."
```

## Refreshing Tokens

When the access token expires, use the refresh token:

```bash
curl -X POST http://localhost:3005/refresh \
  -H "Content-Type: application/json" \
  -d '{
    "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g..."
  }'
```

**Response:**
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "bmV3IHJlZnJlc2ggdG9rZW4...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

> **Note**: The refresh token is rotated - save the new one!

## Logout

Invalidate the current session:

```bash
curl -X POST http://localhost:3005/logout \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..."
```

## Account Lockout

After 5 failed login attempts (configurable), the account is locked for 15 minutes.

**Locked Response:**
```json
{
  "error": "account_locked",
  "message": "This account is locked for 900 seconds.",
  "retry_after": 900
}
```

The status is `403`, and the `Retry-After` header carries the same number of seconds. Phone sign-in
(`POST /login/phone`) answers a lockout as `429 rate_limited` with `retry_after`. Branch on `error`, never on
`message`.

## Two-Factor Authentication

If the account needs its second factor, sign-in returns a challenge instead of tokens:

```json
{
  "requires_mfa": true,
  "mfa_token": "...",
  "mfa_methods": ["totp", "passkey", "backup"]
}
```

Complete login with 2FA code - see [Two-Factor Authentication](./2fa.md).

## Best Practices

1. **Store tokens securely** - Use httpOnly cookies or secure storage
2. **Handle token expiry** - Implement automatic refresh
3. **Logout on sensitive actions** - Password change, etc.
4. **Use HTTPS** - Always in production
