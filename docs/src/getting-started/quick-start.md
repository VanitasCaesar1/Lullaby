# Quick Start

Get Treato ID running in 5 minutes.

## Prerequisites

- Rust 1.70+ (`rustup update stable`)
- OpenSSL (for WebAuthn)
  - **Windows**: Install from [slproweb.com/products/Win64OpenSSL.html](https://slproweb.com/products/Win64OpenSSL.html)
  - **macOS**: `brew install openssl`
  - **Linux**: `apt install libssl-dev` or `dnf install openssl-devel`

## Build & Run

```bash
# Clone the repository
git clone https://github.com/treatosearch/treato-id.git
cd treato-id

# Build (release mode recommended)
cargo build --release

# Run
./target/release/treato-api
```

### Windows OpenSSL Setup

```powershell
$env:OPENSSL_LIB_DIR = "C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD"
$env:OPENSSL_INCLUDE_DIR = "C:\Program Files\OpenSSL-Win64\include"
cargo build --release
```

## Verify It's Running

```bash
curl http://localhost:3005/health
# Returns: OK
```

## Create Your First User

```bash
curl -X POST http://localhost:3005/register \
  -H "Content-Type: application/json" \
  -d '{
    "email": "admin@example.com",
    "password": "MySecurePassword123!"
  }'
```

Response:
```json
{
  "id": "550e8400-e29b-41d4-a716-446655440000",
  "email": "admin@example.com",
  "message": "User registered successfully"
}
```

## Login

```bash
curl -X POST http://localhost:3005/login \
  -H "Content-Type: application/json" \
  -d '{
    "email": "admin@example.com",
    "password": "MySecurePassword123!"
  }'
```

Response:
```json
{
  "access_token": "eyJhbGciOiJIUzI1NiIs...",
  "refresh_token": "dGhpcyBpcyBhIHJlZnJlc2g...",
  "token_type": "Bearer",
  "expires_in": 900
}
```

## Use the Access Token

```bash
curl http://localhost:3005/profile \
  -H "Authorization: Bearer eyJhbGciOiJIUzI1NiIs..."
```

## What's Next?

- [Configuration](./configuration.md) - Customize ports, JWT settings, etc.
- [OAuth 2.0](../concepts/oauth2.md) - Integrate with your apps
- [Two-Factor Auth](../concepts/2fa.md) - Add TOTP or Passkeys
