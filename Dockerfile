# Lullaby: the server binary plus the hosted pages and console (web/, built into static/).
#   docker build -t lullaby .
#   docker build --build-arg CARGO_FEATURES=openfga -t lullaby .   # with the OpenFGA mirror
# Example stack: deploy/docker-compose.yml. Configuration: docs/src/getting-started/configuration.md.

# ── Stage 1: Build the web app (hosted sign-in, account pages, console) ─────
FROM node:22-alpine AS web-builder

WORKDIR /build
COPY web/ ./web/
RUN mkdir -p static
WORKDIR /build/web
RUN npm ci --ignore-scripts
# vite writes to ../static, i.e. /build/static.
RUN npm run build

# ── Stage 2: Build Rust binary ──────────────────────────────────────────────
FROM rust:1.95-bookworm AS rust-builder

WORKDIR /app

# samael (SAML) builds against libxmlsec1 through bindgen, so the build needs the C headers,
# pkg-config and libclang.
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    libssl-dev \
    libxml2-dev \
    libxmlsec1-dev \
    libclang-dev \
    clang \
    && rm -rf /var/lib/apt/lists/*

# Copy everything needed for the build
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY migrations/ migrations/

# Build the binary. Optional cargo features, e.g. `--build-arg CARGO_FEATURES=openfga` for the
# OpenFGA mirror (docs/src/advanced/openfga.md).
ARG CARGO_FEATURES=""
RUN cargo build --release --bin lullaby ${CARGO_FEATURES:+--features "$CARGO_FEATURES"}

# ── Stage 3: Runtime ────────────────────────────────────────────────────────
FROM debian:bookworm-slim AS runtime

# libxmlsec1-openssl, libxml2 and libssl3 are the shared libraries the binary links for SAML.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    libxmlsec1-openssl \
    libxml2 \
    libssl3 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Run as an unprivileged user.
RUN groupadd -r lullaby && useradd -r -g lullaby -s /usr/sbin/nologin lullaby

COPY --from=rust-builder /app/target/release/lullaby /app/lullaby
# config.toml is the commented example; every deployment setting can be overridden by environment
# variables (or mount your own file over /app/config.toml).
COPY config.toml /app/config.toml
# The tracked static files (index.html, docs, favicon), then the freshly built bundle over them.
COPY static/ /app/static/
COPY --from=web-builder /build/static/ /app/static/
# Generated keys land here when no key is configured; mount a volume to keep them.
RUN mkdir -p /app/keys && chown -R lullaby:lullaby /app/keys

USER lullaby

# Listen on every interface inside the container. On a public bind the server refuses to start
# with an unsafe configuration (open CORS, localhost issuer, no master key, ...) unless
# LULLABY_ALLOW_INSECURE=1, which is for local try-outs only.
ENV HOST=0.0.0.0 \
    PORT=3005 \
    LOG_FORMAT=json \
    KEYS_PATH=/app/keys

EXPOSE 3005
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/lullaby", "--healthcheck"]
CMD ["/app/lullaby"]
