# Authentication API

## Register

Create a new user account.

```http
POST /register
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "SecurePassword123!"
}
```

### Response

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "message": "User registered successfully"
}
```

### Errors

| Status | Error | Description |
|--------|-------|-------------|
| 400 | `invalid_email` | Email format invalid |
| 400 | `weak_password` | Password too short (min 8 chars) |
| 409 | `user_exists` | Email already registered |

---

## Login

Authenticate and receive tokens.

```http
POST /login
Content-Type: application/json

{
  "email": "user@example.com",
  "password": "SecurePassword123!"
}
```

### Response (Success)

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

### Response (2FA Required)

```json
{
  "requires_2fa": true,
  "methods": ["totp", "webauthn"],
  "session_token": "temp_session_token..."
}
```

### Errors

| Status | Error | Description |
|--------|-------|-------------|
| 401 | `invalid_credentials` | Wrong email or password |
| 403 | `account_locked` | Too many failed attempts |
| 403 | `account_suspended` | Account suspended by admin |

---

## Logout

Invalidate the current session.

```http
POST /logout
Authorization: Bearer <access_token>
```

### Response

```json
{
  "message": "Logged out successfully"
}
```

---

## Refresh Token

Get a new access token using a refresh token.

```http
POST /refresh
Content-Type: application/json

{
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g..."
}
```

### Response

```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "bmV3IHJlZnJlc2ggdG9rZW4...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

> **Note**: Refresh tokens are rotated. Always save the new refresh token.

### Errors

| Status | Error | Description |
|--------|-------|-------------|
| 401 | `invalid_token` | Refresh token invalid or expired |
| 401 | `token_revoked` | Token was revoked |

---

## Email Verification

### Send Verification Email

```http
POST /email/verify/send
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "email": "newemail@example.com"  // Optional, defaults to current email
}
```

### Verify Email

```http
POST /email/verify/:token
```

### Resend Verification

```http
POST /email/resend
Authorization: Bearer <access_token>
```

---

## Password Reset

### Request Reset

```http
POST /password/reset/request
Content-Type: application/json

{
  "email": "user@example.com"
}
```

**Response** (always returns success to prevent enumeration):
```json
{
  "message": "If an account exists with this email, a reset link has been sent",
  "expires_in_minutes": 60
}
```

### Validate Token

```http
GET /password/reset/:token/validate
```

### Complete Reset

```http
POST /password/reset/:token
Content-Type: application/json

{
  "new_password": "NewSecurePassword123!"
}
```

---

## Health Check

```http
GET /health
```

**Response**: `OK`
