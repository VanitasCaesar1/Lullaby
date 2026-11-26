# Webhooks

> **Note**: Webhooks are planned for a future release.

## Overview

Webhooks notify your application of events in Treato ID:
- User registration
- Login events
- Password changes
- 2FA changes
- Account deletion

## Planned Events

| Event | Description |
|-------|-------------|
| `user.created` | New user registered |
| `user.updated` | Profile updated |
| `user.deleted` | Account deleted |
| `user.login` | Successful login |
| `user.logout` | User logged out |
| `security.password_changed` | Password changed |
| `security.2fa_enabled` | 2FA enabled |
| `security.2fa_disabled` | 2FA disabled |

## Payload Format (Planned)

```json
{
  "id": "evt_abc123",
  "type": "user.created",
  "timestamp": "2024-01-15T10:00:00Z",
  "data": {
    "user_id": "550e8400-e29b-41d4-a716-446655440000",
    "email": "user@example.com"
  }
}
```

## Security (Planned)

- HTTPS required
- Signature verification
- Retry with exponential backoff
- Event deduplication

## Configuration (Planned)

```http
POST /webhooks
{
  "url": "https://yourapp.com/webhooks/treato-id",
  "events": ["user.created", "user.login"],
  "secret": "your_webhook_secret"
}
```

## Timeline

Check the GitHub repository for updates on webhook support.
