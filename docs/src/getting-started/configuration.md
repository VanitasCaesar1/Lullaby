# Configuration

Treato ID uses a TOML configuration file. By default, it looks for `config.toml` in the current directory.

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
| `TREATO_ID_HOST` | server.host | `0.0.0.0` |
| `TREATO_ID_PORT` | server.port | `3005` |
| `TREATO_ID_JWT_ISSUER` | jwt.issuer | `https://auth.example.com` |
| `TREATO_ID_DATA_PATH` | storage.path | `/var/lib/treato-id` |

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
path = "/var/lib/treato-id/data"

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

## Logging

Control log verbosity with the `RUST_LOG` environment variable:

```bash
# Debug logging
RUST_LOG=debug ./treato-api

# Info only
RUST_LOG=info ./treato-api

# Specific modules
RUST_LOG=treato_api=debug,treato_auth_core=info ./treato-api
```

## WebAuthn Configuration

For passkey support, configure your relying party:

```toml
[webauthn]
rp_id = "yourdomain.com"           # Your domain (no protocol)
rp_origin = "https://yourdomain.com"
rp_name = "Your App Name"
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
