# Multi-stage Dockerfile for WebSentinel ID (api and worker binaries)
FROM rust:1.86-slim-bookworm AS builder
WORKDIR /app
RUN apt-get update && apt-get install -y pkg-config libssl-dev ca-certificates && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock* ./
COPY crates ./crates
COPY config ./config
RUN cargo build --release --bin websentinel-api --bin websentinel-worker

FROM debian:bookworm-slim AS runtime-base
WORKDIR /app
RUN apt-get update && apt-get install -y ca-certificates libssl3 && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 1000 sentinel
USER sentinel

FROM runtime-base AS api
COPY --from=builder /app/target/release/websentinel-api /usr/local/bin/websentinel-api
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/websentinel-api"]

FROM runtime-base AS worker
COPY --from=builder /app/target/release/websentinel-worker /usr/local/bin/websentinel-worker
ENTRYPOINT ["/usr/local/bin/websentinel-worker"]
