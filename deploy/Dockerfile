# Treato ID Server
# Build: docker build -f deploy/Dockerfile -t treato-id:latest .

# ── Stage 1: Build frontend ──
FROM node:22-slim AS frontend

WORKDIR /build/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

# ── Stage 2: Build Rust binary ──
FROM rust:1.83-bookworm AS builder

WORKDIR /build

# Install build dependencies for RocksDB (lz4 compression)
RUN apt-get update && apt-get install -y \
    cmake \
    clang \
    && rm -rf /var/lib/apt/lists/*

# Copy manifests first for dependency caching
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

# Build release binary
RUN cargo build --release --bin spring-api

# Runtime stage — minimal image
FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y \
    ca-certificates \
    wget \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# Copy binary
COPY --from=builder /build/target/release/spring-api /app/

# Copy default config
COPY config.toml /app/

# Copy static UI files (built by frontend stage)
COPY --from=frontend /build/static /app/static/
# Copy additional static files not part of the React build
COPY static/docs.html static/docs.css static/docs.js static/device.js static/favicon.svg /app/static/

# Create data and keys directories
RUN mkdir -p /app/data /app/keys

EXPOSE 3005

CMD ["/app/spring-api"]
