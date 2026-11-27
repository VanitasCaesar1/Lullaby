# Installation

Lullaby ships as one binary, `lullaby`, plus the built web app in `static/`. Run it from a container image or build it
from source.

## Container image

The repository's `Dockerfile` builds the web app, the binary and a small Debian runtime image that runs as the
unprivileged user `lullaby`, listens on `0.0.0.0:3005` and has a `HEALTHCHECK` (`lullaby --healthcheck`, which calls
`/health` on loopback, so the image needs no curl).

```bash
docker build -t lullaby .
docker build --build-arg CARGO_FEATURES=openfga -t lullaby .   # with the optional OpenFGA mirror
```

Released images are published as `ghcr.io/vanitascaesar1/lullaby:<version>` (linux/amd64 and linux/arm64) once a
release is tagged; pin a version. Upgrades and rollbacks: [Upgrading](upgrading.md).

`deploy/docker-compose.yml` is a minimal example stack (PostgreSQL, Redis, Lullaby) reading its settings from `.env`;
see the [Quick start](quick-start.md). For production, put a TLS-terminating reverse proxy in front, set
`TRUSTED_PROXY_CIDRS` to the proxy's network so client addresses are read from its headers, and mount a volume at
`/app/keys` (or keep the signing key in the database with `SECRETS_MASTER_KEYS`).

## From source

### Requirements

| Dependency | Version | Why |
|---|---|---|
| Rust | 1.95+ | the workspace's `rust-version` |
| Node.js | 22 | builds the web app (`web/`) into `static/` |
| pkg-config, OpenSSL | | TLS, WebAuthn |
| libxml2, libxmlsec1, libclang | | SAML (`samael` links libxmlsec1 through bindgen) |
| PostgreSQL | 14+ | the database (tested on 17 and 18) |
| Redis or Dragonfly | Redis 6+ | codes, ceremony state, rate limits |

macOS:

```bash
brew install pkg-config openssl libxml2 libxmlsec1
```

`.cargo/config.toml` puts Homebrew's libxml2 first on the link path: a binary that links the system libxml2 next to
Homebrew's crashes as soon as SAML code runs.

Debian and Ubuntu:

```bash
sudo apt-get install -y build-essential pkg-config libssl-dev libxml2-dev libxmlsec1-dev libclang-dev clang
```

### Build

```bash
(cd web && npm ci && npm run build)            # writes static/
cargo build --release --bin lullaby            # target/release/lullaby
cargo build --release --bin lullaby --features openfga   # optional OpenFGA mirror
```

The binary reads the `config.toml` that `LULLABY_CONFIG` names, else the one next to the executable, else the one in
the working directory, and serves `static/` from beside it (see [Configuration](configuration.md)); from the
repository root the defaults work. Migrations are compiled into the binary and applied at start-up; there is no
separate migration step.

## Commands

| Command | What it does |
|---|---|
| `lullaby` | Runs the server |
| `lullaby grant-owner <email>` | Makes the account with this verified address a console Owner, then exits (the first Owner of a new deployment). Reads the same configuration as the server, from any directory |
| `lullaby --healthcheck` | Calls `GET /health` on `127.0.0.1:$PORT` and exits 0 on `200` |

## Health and metrics

- `GET /health`: `200` when the process answers (liveness).
- `GET /health/detailed`: database and cache status.
- `GET /metrics`: Prometheus metrics, behind the console session (Admin role).
