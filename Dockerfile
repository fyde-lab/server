# Build context is this repository:
#
#   docker build -t fyde-server .
#
# fyde-sdk is only a dev-dependency (tests/), fetched from git by Cargo.lock's
# pinned commit when cargo resolves; the release binary doesn't build it.
#
# Keep the Rust version on rust-toolchain.toml's.
FROM rust:1.98.1-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system --gid 10001 fyde \
    && useradd --system --uid 10001 --gid fyde --no-create-home --shell /usr/sbin/nologin fyde

WORKDIR /app
COPY --from=builder /build/target/release/fyde-server /app/fyde-server

# Set DATABASE_URL to the Postgres database to use, e.g.
# postgres://fyde:secret@db:5432/fyde (created on first start if missing),
# and FYDE_STORE_URL to the script store (fyde-lab/store) to read scripts
# from, e.g. https://store.example.com (required).
EXPOSE 40051 40052

USER 10001:10001
ENTRYPOINT ["/app/fyde-server"]
