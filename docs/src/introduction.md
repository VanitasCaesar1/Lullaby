# Treato ID

**Treato ID** is a Rust-native authentication and identity service for the Treato ecosystem. One account, everywhere.

## What is Treato ID?

Treato ID is what Google Account is to Google - the unified identity layer that connects all Treato services:

- **Treato Web** - Web search engine
- **Ripple Browser** - Privacy-focused browser
- **Tide Mail** - Email service
- **Droplet** - Cloud storage
- **Flow** - Document collaboration
- **Current** - Calendar
- **Dew** - Notes

## Features

### Authentication
- Email/password registration and login
- JWT access tokens with refresh token rotation
- Session management with device tracking
- Account lockout protection

### OAuth 2.0 & OpenID Connect
- Full OAuth 2.0 authorization code flow
- PKCE support for public clients
- OpenID Connect with ID tokens
- Standard discovery endpoints

### Two-Factor Authentication
- TOTP (Google Authenticator, Authy)
- WebAuthn / Passkeys (hardware keys, biometrics)
- Backup codes for recovery

### Security
- Argon2 password hashing
- Rate limiting (IP and email based)
- Audit logging
- Login history tracking

### Privacy
- Minimal data collection
- GDPR-compliant data export
- Account deletion
- No tracking or analytics

## Why Rust?

Treato ID is built entirely in Rust for:

- **Memory safety** - No buffer overflows or data races
- **Performance** - Fast startup, low memory usage
- **Reliability** - Strong type system catches bugs at compile time
- **Single binary** - Easy deployment, no runtime dependencies

## Quick Example

```bash
# Register a new user
curl -X POST http://localhost:3005/register \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "password": "securepassword123"}'

# Login
curl -X POST http://localhost:3005/login \
  -H "Content-Type: application/json" \
  -d '{"email": "user@example.com", "password": "securepassword123"}'
```

## Next Steps

- [Quick Start](./getting-started/quick-start.md) - Get Treato ID running in 5 minutes
- [API Reference](./api/authentication.md) - Explore all endpoints
- [Integration Guides](./guides/web-apps.md) - Add Treato ID to your app
