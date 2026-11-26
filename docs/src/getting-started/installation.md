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
git clone https://github.com/VanitasCaesar1/Lullaby.git
cd Lullaby

# Build release binary
cargo build --release

# Binary location
./target/release/lullaby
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
docker build -t lullaby .

# Run container
docker run -d \
  --name lullaby \
  -p 3005:3005 \
  -v lullaby-data:/app/data \
  lullaby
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
./lullaby --version

# Health check
curl http://localhost:3005/health
```

## Directory Structure

After running, Lullaby creates:

```
lullaby/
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
