# ── Stage 1: Build SolidJS admin dashboard ──────────────────────────────────
FROM node:22-alpine AS web-builder

WORKDIR /build
COPY web/ ./web/
RUN mkdir -p static
WORKDIR /build/web
RUN npm ci --ignore-scripts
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

# Create non-root user for runtime security
RUN groupadd -r lullaby && useradd -r -g lullaby -s /bin/false lullaby

COPY --from=rust-builder /app/target/release/lullaby /app/lullaby
COPY config.toml /app/config.toml
COPY static/ /app/static/
COPY --from=web-builder /build/static/ /app/static/
COPY migrations/ /app/migrations/
RUN mkdir -p /app/keys /app/data && chown -R lullaby:lullaby /app/keys /app/data

USER lullaby

EXPOSE 3005
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["/app/lullaby", "--healthcheck"]
CMD ["/app/lullaby"]
