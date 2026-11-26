# Installation

## From Source

### Requirements

| Dependency | Version | Notes |
|------------|---------|-------|
| Rust | 1.70+ | `rustup update stable` |
| OpenSSL | 1.1+ | Required for WebAuthn |

### Build Steps

```bash
# Clone
git clone https://github.com/treatosearch/treato-id.git
cd treato-id

# Build release binary
cargo build --release

# Binary location
./target/release/treato-api
```

### Platform-Specific Notes

#### Windows

Install OpenSSL from [slproweb.com](https://slproweb.com/products/Win64OpenSSL.html), then set environment variables:

```powershell
$env:OPENSSL_LIB_DIR = "C:\Program Files\OpenSSL-Win64\lib\VC\x64\MD"
$env:OPENSSL_INCLUDE_DIR = "C:\Program Files\OpenSSL-Win64\include"
cargo build --release
```

#### macOS

```bash
brew install openssl
export OPENSSL_DIR=$(brew --prefix openssl)
cargo build --release
```

#### Linux (Debian/Ubuntu)

```bash
sudo apt update
sudo apt install build-essential libssl-dev pkg-config
cargo build --release
```

#### Linux (Fedora/RHEL)

```bash
sudo dnf install gcc openssl-devel
cargo build --release
```

## Docker

```bash
# Build image
docker build -t treato-auth .

# Run container
docker run -d \
  --name treato-id \
  -p 3005:3005 \
  -v treato-auth-data:/app/data \
  treato-auth
```

See [Docker Deployment](../self-hosting/docker.md) for production setup.

## Pre-built Binaries

Coming soon - we'll provide pre-built binaries for:
- Windows x64
- macOS x64 (Intel)
- macOS arm64 (Apple Silicon)
- Linux x64

## Verify Installation

```bash
# Check version
./treato-api --version

# Health check
curl http://localhost:3005/health
```

## Directory Structure

After running, Treato ID creates:

```
treato-id/
├── config.toml      # Configuration file
└── data/            # RocksDB database
    ├── users/
    ├── sessions/
    ├── tokens/
    └── audit/
```

## Next Steps

- [Configuration](./configuration.md) - Customize settings
- [Quick Start](./quick-start.md) - Create your first user
