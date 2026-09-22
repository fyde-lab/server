# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`fyde-server` is the Rust gRPC backend for the Fyde project. It's one component of a larger workspace of sibling directories (not a Cargo workspace, just adjacent checkouts under `../`):

- `../api-protos` — protobuf definitions shared across components (this repo consumes them at build time)
- `../sdk` — client SDK
- `../cli` — terminal client
- `../server` — this repository

## Commands

```sh
cargo build              # build (also regenerates gRPC code from ../api-protos/*.proto)
cargo test                # run all tests
cargo test <name>         # run a single test by name (substring match)
cargo fmt                 # format
cargo clippy              # lint
```

There is no separate integration test suite; unit tests live inline in each module under `#[cfg(test)] mod tests`, exercising the service layer against an in-memory SQLite database (`sqlite::memory:`).

Running the server: `cargo run`. It listens for gRPC on `0.0.0.0:40051`. The SQLite database path defaults to `sqlite://fyde.db` (created on demand) and can be overridden with `DATABASE_URL`.

The dev shell (`../shell.nix`, via `direnv`/`.envrc`) provides `rustc`, `cargo`, `rustfmt`, `clippy`, `rust-analyzer`, and `protoc`. `protoc` (or an equivalent on `PATH`) is required for `build.rs` to compile the `.proto` files.

## Architecture

Protobuf schemas live outside this repo, in `../api-protos/*.proto`. `build.rs` compiles them via `tonic-prost-build` at build time (`OUT_DIR`), so generated gRPC code is not checked in — each feature module includes it with `tonic::include_proto!` inside a `proto` submodule (e.g. `domains::changelog::grpc_handler::proto`).

Each domain (`src/domains/changelog/`, `src/domains/sessions/`, `src/domains/users/`) is a self-contained module following the same four-layer split.

- **`models.rs`** — the domain-specific structs (e.g. `ChangelogEntry`, `Session`/`NewSession`, `User`/`NewUser`/`LoggedInUser`) with no logic beyond field definitions and derives. The domain error enum and `Result` alias stay in `mod.rs`, not `models.rs`.
- **`mod.rs`** — re-exports the domain types from `models.rs`, plus the domain error enum, `Result` alias, and a `Service` trait (`changelog::Service`, `SessionsService`, `UsersService`) describing business-level operations. This is the layer other code depends on.
- **`service.rs`** — the concrete `Default*Service` implementing the trait: business logic (id generation, password hashing, validation) that is storage-agnostic and depends only on a `Storage` trait object.
- **`storage_sqlite.rs`** — a `*Storage` trait (persistence-only operations, no business logic) plus a SQLite implementation. Schema is not created here; it comes from the `migrations/` directory (see below).
- **`grpc_handler.rs`** — the tonic service impl translating between proto messages and domain types/errors, and a `server(Arc<dyn Service>)` constructor that wires a service into a tonic gRPC server. Includes the generated proto module. `sessions` has no `grpc_handler.rs`: it's not exposed as its own gRPC service (see the doc comment on `SessionsService`), only depended on in-process by `changelog` and `users`.

Dependency direction: `grpc_handler` → `Service` trait → `Storage` trait. Concrete types are injected as `Arc<dyn Trait>` (see `main.rs`).

This is a simplified hexagonal (ports-and-adapters) architecture, and the boundary is strict: **all business logic — validation, id generation, password hashing, business rules, orchestration — lives in `service.rs` and nowhere else.** `grpc_handler.rs` is a transport adapter: it only translates between proto messages and domain types/errors and wires the service into tonic, no business rules. `storage_sqlite.rs` is a persistence adapter: it only issues SQL and maps rows to/from domain types, no business rules. If you find yourself validating input or making a business decision inside `grpc_handler.rs` or `storage_sqlite.rs`, move it into `service.rs`.

`src/tools/sqlite.rs` provides a single shared `SqlitePool`, capped at `max_connections(1)` (SQLite allows only one writer at a time), used by the changelog, sessions, and users storages — see `main.rs` for how the pool and services are assembled and registered with the tonic server. `sqlite::connect` also applies pending migrations from `migrations/` (via `sqlx::migrate!`) before returning the pool, so every table exists — including in the in-memory `sqlite::memory:` databases used by tests — before any storage touches it.

The server has no documents domain of its own: it only relays opaque, client-encrypted changelog entries (`encrypted_content`) via `changelog`. Document content and metadata are assembled, encrypted, and decrypted entirely client-side, in `../sdk`'s `documents` module.

### Testing: `service.rs` tests use `mockall`, not real storage

**`service.rs` business logic must be tested only against `mockall`-generated mocks of its dependency traits, never against a real storage/service implementation.** Every domain's `*Storage` trait (`ChangelogStorage`, `UsersStorage`, `SessionsStorage`) is `#[async_trait]` plus `#[cfg_attr(test, mockall::automock)]`, and `service.rs` tests build the service under test from the generated `Mock*Storage` type instead of a real `Sqlite*Storage` — see `sessions/storage_sqlite.rs` + `sessions/service.rs` for the reference pattern (a `Mutex`-backed map/list captured by the mock's `.returning()` closures fakes the real storage's persistence semantics). `SessionsService` itself is also `automock`-able, since `users/service.rs` depends on it as a cross-domain dependency and going through a real `DefaultSessionsService` would transitively hit real `SqliteSessionsStorage`. `storage_sqlite.rs` files are the exception: their own tests exercise the real SQLite adapter, which is correct there — never in `service.rs`.

### Testing: `Fake*` builders for fixture data

Every domain struct in a `models.rs` that isn't itself a request/input type passed into a `Service` trait method (i.e. every entity a domain returns rather than takes as a parameter — `ChangelogEntry`, `Session`, `User`, `LoggedInUser`; not `NewSession`/`NewUser`) has a matching `Fake*` builder in the same file, behind `#[cfg(test)]`: `FakeChangelogEntry`, `FakeSession`, `FakeUser`, `FakeLoggedInUser`. `FakeX::new()` fills every field with random-but-plausible data (via `src/testing.rs`'s primitives — `random_bytes`, `random_hex`, `random_username`, `random_device_name`, `random_past_timestamp`, all backed by `Uuid::new_v4()` rather than a dedicated `rand` dependency), `.with_<field>(value)` overrides one field at a time, and `.build()` consumes the builder into the real struct. Use these instead of hand-writing struct literals in new tests. Where one entity embeds another's id (`LoggedInUser.session.user_id` must equal `LoggedInUser.user.id`), the builder keeps them in sync by default (see `FakeLoggedInUser::new`/`with_user` in `users/models.rs`) — don't bypass that by constructing the embedded struct separately unless the test specifically wants an incoherent pair. `Fake*` types and their builder methods are `pub(crate)`, re-exported from `mod.rs` only when another domain's tests need them (e.g. `sessions::FakeSession` used by `users/models.rs`); don't export one pre-emptively before something outside its own file needs it, since an unused `pub(crate) use` fails the crate's clean-clippy bar.

### Errors

Each domain's `mod.rs` defines its own `thiserror` enum (`ChangelogError`, `SessionsError`, `UsersError`, plus `UuidError` in `src/tools/uuid/`), each with a `Storage(String)` variant covering persistence failures.

**Every error must be wrapped with a context message before it's returned** — not a bare `err.to_string()`. The `storage_err` helpers in `storage_sqlite.rs` currently do just that (e.g. `sessions/storage_sqlite.rs:12`, `changelog/storage_sqlite.rs:12`); that's a known gap, not a pattern to copy. Prefer `UsersError::Storage(format!("failed to insert user: {err}"))` over `UsersError::Storage(err.to_string())`. See `../sdk/CLAUDE.md`'s Errors section for an `ErrorContext`/`.context()` helper worth mirroring here.
