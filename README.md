# Treato ID

Treato's unified identity and authentication service. One account for the entire Treato ecosystem — mobile app, web dashboard, clinic portal, ads platform, and Treato Watch.

Plan: `docs/PLAN.md`. Rust rules: `docs/RUST_RULES.md`.

## Stack

- **Backend**: Rust (Axum) + PostgreSQL (sqlx) + Dragonfly (cache)
- **Web UI**: SolidJS + Tailwind CSS v4 + Vite
- **Auth**: OAuth 2.0 / OpenID Connect
- **Tokens**: JWT (RS256) + opaque refresh tokens
- **2FA**: TOTP, WebAuthn/Passkeys, Backup Codes
- **SSO**: SAML 2.0 + OIDC (enterprise)

## Quick Start

```bash
# Build
cargo build --release

# Run (default port 3005)
cargo run --release

# Web UI development
cd web && npm run dev
```

## Features

### Authentication
- Email + password registration/login
- Phone OTP authentication (bring-your-own provider)
- Passwordless passkey login (WebAuthn)
- LDAP/corporate directory login
- Enterprise SSO (SAML 2.0 + OIDC)

### OAuth 2.0 Provider
- Authorization code flow with PKCE
- Client credentials grant
- Device authorization grant (RFC 8628)
- Dynamic client registration (RFC 7591)
- Pushed authorization requests (RFC 9126)
- Token introspection and revocation

### OpenID Connect
- ID tokens (RS256 signed)
- UserInfo endpoint
- Discovery document
- JWKS endpoint

### Security
- TOTP 2FA (Google Authenticator compatible)
- WebAuthn / Passkeys
- Backup codes (10 codes, one-time use)
- Login history and account activity timeline
- Trusted devices
- Rate limiting (IP + email based)
- Audit logging
- Account lockout after failed attempts

### Account Management
- Profile management (name, avatar)
- Password change
- Email change flow
- Active sessions (view + revoke)
- Connected apps (view + revoke)
- Trusted devices management
- API keys (create, list, revoke)
- Data export (GDPR)
- Account deletion

### Admin Dashboard
- User management (list, view, suspend, delete, unlock)
- Role management (User, Admin, SuperAdmin)
- System statistics
- Audit log viewer + export
- Webhook management (CRUD + test deliveries)
- User impersonation
- LDAP directory configuration
- Client secret rotation

### Organizations & SSO
- Organization CRUD
- SAML 2.0 SSO configuration
- OIDC SSO configuration
- Domain verification
- Member management

## Web UI Pages

| Page | Route | Auth |
|------|-------|------|
| Sign in | `/login` | Public |
| Password reset | `/password/reset` | Public |
| Email verification | `/email/verify/:token` | Public |
| Dashboard | `/dashboard` | Admin |
| Users | `/dashboard/users` | Admin |
| Groups | `/dashboard/groups` | Admin |
| Organizations | `/dashboard/organizations` | Admin |
| Applications | `/dashboard/applications` | Admin |
| Security | `/dashboard/security` | Admin |
| Audit Logs | `/dashboard/audit` | Admin |
| Webhooks | `/dashboard/webhooks` | Admin |
| Settings | `/dashboard/settings` | Admin |
| My Profile | `/account/profile` | Auth |
| My Security | `/account/security` | Auth |
| Active Sessions | `/account/sessions` | Auth |
| Connected Apps | `/account/apps` | Auth |
| Trusted Devices | `/account/devices` | Auth |
| API Keys | `/account/api-keys` | Auth |
| Account Activity | `/account/activity` | Auth |
| Login History | `/account/login-history` | Auth |

## Pre-registered OAuth Clients

| Client ID | Name | Redirect URIs |
|-----------|------|---------------|
| `treato-web` | Treato Web | localhost:3000, app.treato.com |
| `treato-mobile` | Treato Mobile | treato://callback |
| `treato-clinic` | Treato Clinic | localhost:3000, clinic.treato.com |
| `treato-ads` | Treato Ads | localhost:4322, ads.treato.com |
| `treato-admin` | Treato Admin | localhost:4321, admin.treato.com |
| `treato-website` | Treato Website | localhost:3100, treato.com |
| `treato-watch` | Treato Watch | localhost:3200, watch.treato.com |

## Configuration

```toml
[server]
host = "127.0.0.1"
port = 3005

[jwt]
issuer = "https://id.treato.com"
access_token_ttl_secs = 900
refresh_token_ttl_secs = 2592000

[storage]
database_url = "postgres://user:pass@host/db"  # or DATABASE_URL env

[security]
max_login_attempts = 5
lockout_duration_secs = 900
otp_ttl_secs = 300
```

## Project Structure

```
treato-auth/
├── crates/
│   ├── common/     # Shared types
│   ├── auth/       # Auth logic (JWT, password, TOTP, WebAuthn)
│   ├── storage/    # PostgreSQL via sqlx, plus Dragonfly cache
│   └── api/        # Axum HTTP server + handlers
├── web/            # SolidJS admin dashboard
│   ├── src/
│   │   ├── pages/          # Route pages
│   │   ├── components/     # UI components
│   │   └── lib/            # API client, auth, utils
│   └── package.json
└── static/         # Built web assets + docs
```

Storage is PostgreSQL via sqlx. There is no `data/` RocksDB directory.

## License

MIT OR Apache-2.0
