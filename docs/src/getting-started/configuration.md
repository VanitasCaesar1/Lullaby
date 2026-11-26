# Configuration

Lullaby uses a TOML configuration file. By default, it looks for `config.toml` in the current directory.

## Full Configuration Reference

```toml
[server]
host = "127.0.0.1"      # Bind address (use 0.0.0.0 for all interfaces)
port = 3005             # HTTP port

[jwt]
issuer = "http://localhost:3005"  # Token issuer (your domain in production)
access_token_ttl_secs = 900       # Access token lifetime (15 minutes)
refresh_token_ttl_secs = 2592000  # Refresh token lifetime (30 days)

[storage]
path = "./data"         # RocksDB data directory

[security]
max_login_attempts = 5           # Failed attempts before lockout
lockout_duration_secs = 900      # Lockout duration (15 minutes)
```

## Environment Variables

Configuration can be overridden with environment variables:

| Variable | Config Key | Example |
|----------|------------|---------|
| `LULLABY_HOST` | server.host | `0.0.0.0` |
| `LULLABY_PORT` | server.port | `3005` |
| `LULLABY_JWT_ISSUER` | jwt.issuer | `https://auth.example.com` |
| `LULLABY_DATA_PATH` | storage.path | `/var/lib/lullaby` |

## Production Configuration

```toml
[server]
host = "0.0.0.0"
port = 3005

[jwt]
issuer = "https://auth.yourdomain.com"
access_token_ttl_secs = 900      # 15 minutes
refresh_token_ttl_secs = 604800  # 7 days (shorter for security)

[storage]
path = "/var/lib/lullaby/data"

[security]
max_login_attempts = 3           # Stricter lockout
lockout_duration_secs = 1800     # 30 minutes
```

## CORS Configuration

For web applications, configure allowed origins in your reverse proxy or add to config:

```toml
[cors]
allowed_origins = [
    "https://yourdomain.com",
    "https://app.yourdomain.com"
]
allowed_methods = ["GET", "POST", "PUT", "DELETE", "OPTIONS"]
allowed_headers = ["Authorization", "Content-Type"]
```

## OAuth Clients at Boot

The service starts with no OAuth clients. The hosted sign-in and account pages need none, and
applications are normally created in the console or with `POST /clients`. To have clients exist
from the first boot (a fresh environment, CI, configuration kept in version control), declare them
as `[[clients]]` entries:

```toml
[[clients]]
id = "my-web"
name = "My web app"
type = "confidential"                 # or "public"
secret_env = "MY_WEB_CLIENT_SECRET"   # the variable holding the secret, never the secret
redirect_uris = ["https://app.example.com/api/auth/callback"]
allowed_origins = ["https://app.example.com"]
scopes = ["openid", "profile", "email", "offline_access"]
first_party = true

[[clients]]
id = "my-app"
name = "My app"
type = "public"
native = true
redirect_uris = ["com.example.app://oauth2redirect"]
scopes = ["openid", "offline_access"]
```

| Key | Default | Meaning |
|-----|---------|---------|
| `id` | required | Client id: 1 to 128 of `A-Z a-z 0-9 . _ -`. `m2m_…` ids are reserved. |
| `name` | required | Display name. |
| `type` | required | `public` (no secret) or `confidential`. |
| `secret_env` | none | Confidential only, and required there: the environment variable holding the secret (32 bytes or more). |
| `redirect_uris` | `[]` | Exact, absolute redirect URIs; no fragment. Empty for a client-credentials-only machine client. |
| `allowed_origins` | `[]` | Browser origins, `scheme://host[:port]`. |
| `scopes` | `[]` | Scopes the client may ask for. |
| `first_party` | `false` | Skip the consent screen. |
| `native` | `false` | Sessions last as an installed app's. |
| `rotate_refresh_tokens` | `true` | New refresh token on every refresh. |
| `max_sessions_per_user` | `5` | Live sessions per person, 1 to 100. |
| `require_pkce` | `true` | S256 PKCE on every authorization request. |
| `access_token_ttl_secs`, `refresh_inactivity_ttl_secs`, `refresh_absolute_ttl_secs` | unset | Per-client token lifetimes. |

At boot every entry is validated first; an invalid one (unknown key, a literal `secret`, a
duplicate or reserved id, a bad redirect URI or origin, a confidential client whose secret variable
is unset or short) stops the server before anything is written. Then each missing client is
created, and an existing one gets the keys above back as declared: the configuration owns them, so
a console edit to one of them lasts until the next restart, and changing the secret variable rotates
the secret. Branding and the description stay the console's. Removing an entry does not delete the
client. Each creation or change is audited (`Application.Created`, `Application.Updated`) with the
system actor `config`.

Every client id stored at boot, configured or not, is an accepted access-token audience. A client
created later in the console or by dynamic registration is accepted at once by the instance that
created it; other instances of a multi-instance deployment accept it after their next restart.

## Logging

Control log verbosity with the `RUST_LOG` environment variable:

```bash
# Debug logging
RUST_LOG=debug ./lullaby

# Info only
RUST_LOG=info ./lullaby

# Specific modules
RUST_LOG=lullaby=debug,lullaby_core=info ./lullaby
```

## Branding

The name people see in mail, SMS codes, authenticator apps, passkey prompts and the consent
screen comes from one setting (default `Lullaby`; env `PRODUCT_NAME`):

```toml
[branding]
product_name = "Acme ID"
```

## SMS and Email

Neither is sent until you choose a provider. SMS: `twilio`, `webhook` (your own gateway),
`message_central` or `log` (development only). Email: `smtp`, `resend`, `webhook` or `log`.
Phone numbers are E.164; no country is assumed. Secrets come from the environment only.

```toml
[sms]
enabled = true
provider = "twilio"        # TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN, TWILIO_FROM

[email]
provider = "smtp"          # SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD
from_email = "no-reply@example.com"
base_url = "https://auth.example.com"   # links in mail; BASE_URL overrides
```

The server refuses to start when a chosen provider lacks what it needs, and refuses the `log`
providers on `DEPLOYMENT_NAME=production`. Every key and variable, the webhook payloads and their
signatures: [SMS and Email Delivery](../advanced/messaging.md).

## Step-up Purposes for Your Apps

An app that wants a person to prove themselves again before a sensitive action of its own names
the purpose here. The person mints a proof at `POST /account/step-up` with that `purpose` (a
passkey, the authenticator app or a code), and the app spends it once at
`POST /internal/step-up/consume`. A session bound to an organization's IdP cannot mint one.

```toml
[step_up]
app_purposes = ["payout_approve", "data_export"]
```

Names are 3 to 64 lowercase letters, digits or `_`, at most 32 of them, and never one of
Lullaby's own purposes or a `console_` name; the server refuses to start otherwise.

## WebAuthn Configuration

For passkey support, configure your relying party:

```toml
[webauthn]
rp_id = "yourdomain.com"           # Your domain (no protocol)
origins = ["https://yourdomain.com"]
# rp_name = "Your App Name"        # default: [branding] product_name
```

## Domain Verification

An organization proves it owns a domain with a TXT record at `_lullaby-verification.<domain>` or
the file `https://<domain>/.well-known/lullaby-verification.txt`; neither needs a setting. The
CNAME method points `_lullaby-verification.<domain>` at `<token>.<cname_zone>`, a DNS zone you
run. With no zone configured the server refuses the CNAME method.

```toml
[domain_verification]
cname_zone = "verify.yourdomain.com"   # env: DOMAIN_VERIFICATION_CNAME_ZONE
```

## Example Configurations

### Development

```toml
[server]
host = "127.0.0.1"
port = 3005

[jwt]
issuer = "http://localhost:3005"
access_token_ttl_secs = 3600     # 1 hour (longer for dev)
refresh_token_ttl_secs = 2592000

[storage]
path = "./data"

[security]
max_login_attempts = 10          # More lenient for testing
lockout_duration_secs = 60
```

### Docker

```toml
[server]
host = "0.0.0.0"
port = 3005

[jwt]
issuer = "https://auth.example.com"

[storage]
path = "/data"
```

## Next Steps

- [Authentication Flow](../concepts/authentication.md) - Understand how auth works
- [Docker Deployment](../self-hosting/docker.md) - Production deployment
