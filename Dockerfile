# Build context must be the parent directory (the one containing
# `api-protos/`, `server/` and `sdk/`), since build.rs compiles
# ../api-protos/*.proto at build time, server's Cargo.toml has a dev-dependency
# on ../sdk, and this repo has no top-level lockfile tying the three together:
#
#   docker build -f server/Dockerfile -t fyde-server .
#
FROM rust:1.97-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY api-protos ./api-protos
COPY sdk ./sdk
COPY server ./server

WORKDIR /build/server
RUN cargo build --release

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /build/server/target/release/fyde-server /app/fyde-server

# Set DATABASE_URL to the Postgres database to use, e.g.
# postgres://fyde:secret@db:5432/fyde (created on first start if missing).
EXPOSE 40051

ENTRYPOINT ["/app/fyde-server"]
