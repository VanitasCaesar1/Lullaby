# Sessions & Security API

All endpoints require `Authorization: Bearer <access_token>`.

## Sessions

### List Active Sessions

```http
GET /sessions
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "sessions": [
    {
      "id": "session-id-1",
      "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)...",
      "ip_address": "192.168.1.1",
      "created_at": "2024-01-15T10:00:00Z",
      "last_used": "2024-01-20T15:30:00Z",
      "current": true
    },
    {
      "id": "session-id-2",
      "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0)...",
      "ip_address": "10.0.0.5",
      "created_at": "2024-01-18T08:00:00Z",
      "last_used": "2024-01-19T12:00:00Z",
      "current": false
    }
  ]
}
```

### Revoke Session

```http
DELETE /sessions/:id
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "message": "Session revoked"
}
```

### Revoke All Sessions

Revoke all sessions except the current one.

```http
POST /sessions/revoke-all
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "message": "All other sessions revoked",
  "revoked_count": 3
}
```

---

## Login History

### Get Login History

```http
GET /security/login-history
Authorization: Bearer <access_token>
```

**Query Parameters:**
- `limit` - Number of entries (default: 20, max: 100)

**Response:**
```json
{
  "history": [
    {
      "id": "attempt-id",
      "timestamp": "2024-01-20T15:30:00Z",
      "success": true,
      "ip_address": "192.168.1.1",
      "user_agent": "Mozilla/5.0...",
      "country": "US",
      "city": "San Francisco",
      "two_factor_used": "totp"
    },
    {
      "id": "attempt-id-2",
      "timestamp": "2024-01-20T14:00:00Z",
      "success": false,
      "failure_reason": "invalid_credentials",
      "ip_address": "10.0.0.5",
      "user_agent": "curl/7.68.0"
    }
  ]
}
```

---

## Connected Apps

### List Connected Apps

Apps that have been granted access to your account.

```http
GET /apps
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "apps": [
    {
      "client_id": "example-web",
      "name": "Example web app",
      "scopes": ["openid", "profile", "email"],
      "authorized_at": "2024-01-10T10:00:00Z",
      "last_used": "2024-01-20T15:00:00Z"
    },
    {
      "client_id": "notes-app",
      "name": "Notes",
      "scopes": ["openid", "profile"],
      "authorized_at": "2024-01-15T08:00:00Z",
      "last_used": "2024-01-18T12:00:00Z"
    }
  ]
}
```

### Revoke App Access

```http
DELETE /apps/:client_id
Authorization: Bearer <access_token>
```

**Response:**
```json
{
  "message": "App access revoked"
}
```

This revokes all tokens issued to the app for your account; its access tokens are refused at once on every route
(see [What a revocation ends](oauth.md#what-a-revocation-ends)).
