# Profile API

All endpoints require authentication via `Authorization: Bearer <access_token>`.

## Get Profile

```http
GET /profile
Authorization: Bearer <access_token>
```

### Response

```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "user@example.com",
  "email_verified": true,
  "name": "John Doe",
  "avatar_url": "https://example.com/avatar.jpg",
  "created_at": "2024-01-15T10:00:00Z",
  "has_totp": true,
  "has_passkeys": true,
  "passkey_count": 2
}
```

---

## Update Profile

```http
PUT /profile
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "name": "Jane Doe",
  "avatar_url": "https://example.com/new-avatar.jpg"
}
```

### Response

Returns updated profile (same format as GET).

---

## Change Password

```http
PUT /password
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "current_password": "OldPassword123!",
  "new_password": "NewPassword456!"
}
```

### Response

```json
{
  "message": "Password changed successfully"
}
```

### Errors

| Status | Error | Description |
|--------|-------|-------------|
| 401 | `invalid_password` | Current password incorrect |
| 400 | `weak_password` | New password too weak |

---

## Export Data (GDPR)

Download all user data.

```http
GET /account/export
Authorization: Bearer <access_token>
```

### Response

```json
{
  "user": {
    "id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "user@example.com",
    "email_verified": true,
    "name": "John Doe",
    "created_at": "2024-01-15T10:00:00Z",
    "totp_enabled": true,
    "passkey_count": 2
  },
  "sessions": [
    {
      "id": "session-id",
      "user_agent": "Mozilla/5.0...",
      "ip_address": "192.168.1.1",
      "created_at": "2024-01-20T10:00:00Z",
      "last_used": "2024-01-20T15:00:00Z"
    }
  ],
  "login_history": [
    {
      "timestamp": "2024-01-20T10:00:00Z",
      "success": true,
      "ip_address": "192.168.1.1",
      "user_agent": "Mozilla/5.0..."
    }
  ],
  "connected_apps": [
    {
      "client_id": "example-web",
      "client_name": "Example web app",
      "scopes": ["openid", "profile", "email"]
    }
  ],
  "exported_at": "2024-01-20T16:00:00Z"
}
```

---

## Delete Account

Permanently delete account and all data.

```http
DELETE /account
Authorization: Bearer <access_token>
Content-Type: application/json

{
  "password": "CurrentPassword123!",
  "confirmation": "DELETE"
}
```

### Response

```
204 No Content
```

### Errors

| Status | Error | Description |
|--------|-------|-------------|
| 401 | `invalid_password` | Password incorrect |
| 400 | `invalid_confirmation` | Must send "DELETE" |

> ⚠️ **This action is irreversible.** All data is permanently deleted.
