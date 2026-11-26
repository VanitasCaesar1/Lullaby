# Authentication Flow

Treato ID uses JWT (JSON Web Tokens) for stateless authentication with refresh token rotation for security.

## How It Works

```
┌─────────┐                              ┌─────────┐
│  Client │                              │  Treato ID │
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
- **Format**: JWT (HS256 signed)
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

```bash
curl -X POST http://localhost:3005/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "user@example.com",
    "password": "SecurePassword123!"
  }'
```

**Password Requirements:**
- Minimum 8 characters
- Stored using Argon2 hashing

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
  "message": "Account locked due to too many failed attempts",
  "locked_until": "2024-01-15T10:30:00Z"
}
```

## Two-Factor Authentication

If 2FA is enabled, login returns a partial response:

```json
{
  "requires_2fa": true,
  "methods": ["totp", "webauthn"],
  "session_token": "temporary_session_token..."
}
```

Complete login with 2FA code - see [Two-Factor Authentication](./2fa.md).

## Best Practices

1. **Store tokens securely** - Use httpOnly cookies or secure storage
2. **Handle token expiry** - Implement automatic refresh
3. **Logout on sensitive actions** - Password change, etc.
4. **Use HTTPS** - Always in production
