# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

`fyde-server` is the Rust gRPC backend for the Fyde project. It's one component of a larger workspace of sibling directories (not a Cargo workspace, just adjacent checkouts under `../`):

- `../api-protos` — protobuf definitions shared across components, also published to the BSR as `buf.build/fyde-lab/api` (this repo consumes the BSR module at build time, not the local checkout)
- `../sdk` — client SDK
- `../cli` — terminal client
- `../server` — this repository

## Commands

```sh
cargo build              # build (also regenerates gRPC code by fetching buf.build/fyde-lab/api via buf)
cargo test                # run all tests
cargo test <name>         # run a single test by name (substring match)
cargo fmt                 # format
cargo clippy              # lint
```

There is no separate integration test suite; unit tests live inline in each module under `#[cfg(test)] mod tests`, exercising the service layer against an in-memory SQLite database (`sqlite::memory:`).

Running the server: `cargo run`. It listens for gRPC on `0.0.0.0:40051`. The SQLite database path defaults to `sqlite://fyde.db` (created on demand) and can be overridden with `DATABASE_URL`. Log verbosity comes from `RUST_LOG` (`EnvFilter` directives, default `info`, e.g. `RUST_LOG=fyde_server=debug,info`) and the format from `LOG_FORMAT` (`text`, the default, or `json` for one object per line) — see the Logging section below.

The dev shell (`../shell.nix`, via `direnv`/`.envrc`) provides `rustc`, `cargo`, `rustfmt`, `clippy`, `rust-analyzer`, `protoc`, and `buf`. `protoc` is required for `build.rs` to compile the `.proto` files, and `buf` (on `PATH`) is required for `build.rs` to fetch them from the BSR — `cargo build` needs network access to `buf.build` as a result.

## Architecture

Protobuf schemas are published to the Buf Schema Registry as `buf.build/fyde-lab/api` (sourced from `../api-protos`, but `build.rs` never reads that local checkout). At build time, `build.rs` shells out to `buf export buf.build/fyde-lab/api` into `OUT_DIR`, then compiles the exported `.proto` files via `tonic-prost-build`, so generated gRPC code is not checked in — each feature module includes it with `tonic::include_proto!` inside a `proto` submodule (e.g. `domains::changelog::grpc_handler::proto`).

Each domain (`src/domains/accounts/`, `src/domains/changelog/`, `src/domains/plans/`, `src/domains/scripts/`, `src/domains/sessions/`, `src/domains/users/`) is a self-contained module following the same four-layer split.

- **`models.rs`** — the domain-specific structs (e.g. `ChangelogEntry`, `Session`/`NewSession`, `User`/`NewUser`/`LoggedInUser`) with no logic beyond field definitions and derives. The domain error enum and `Result` alias stay in `mod.rs`, not `models.rs`.
- **`mod.rs`** — re-exports the domain types from `models.rs`, plus the domain error enum, `Result` alias, and a `Service` trait (`changelog::Service`, `SessionsService`, `UsersService`) describing business-level operations. This is the layer other code depends on.
- **`service.rs`** — the concrete `Default*Service` implementing the trait: business logic (id generation, validation) that is storage-agnostic and depends only on a `Storage` trait object (and, for `users`, a `tools::opaque::OpaqueServer`; see below).
- **`storage_sqlite.rs`** — a `*Storage` trait (persistence-only operations, no business logic) plus a SQLite implementation. Schema is not created here; it comes from the `migrations/` directory (see below).
- **`grpc_handler.rs`** — the tonic service impl translating between proto messages and domain types/errors, and a `server(Arc<dyn Service>)` constructor that wires a service into a tonic gRPC server. Includes the generated proto module. `sessions` has no `grpc_handler.rs`: it's not exposed as its own gRPC service (see the doc comment on `SessionsService`), only depended on in-process by `changelog` and `users`. Likewise `accounts` (see `AccountsService`), depended on in-process by `users`: every user belongs to an account (`users.account_id`, a NOT NULL foreign key), and `UsersService::finish_registration` creates a fresh account with the new user as its principal (`accounts.principal_user_id`) before inserting the user, both inside one transaction (see the transactor section below), so a failed user insert rolls the account back with it. `principal_user_id` is deliberately not a foreign key — the two NOT NULL references are circular, and the two inserts are separate statements from separate storages.

Dependency direction: `grpc_handler` → `Service` trait → `Storage` trait. Concrete types are injected as `Arc<dyn Trait>` (see `main.rs`).

This is a simplified hexagonal (ports-and-adapters) architecture, and the boundary is strict: **all business logic — validation, id generation, orchestrating the OPAQUE exchange, business rules — lives in `service.rs` and nowhere else.** `grpc_handler.rs` is a transport adapter: it only translates between proto messages and domain types/errors and wires the service into tonic, no business rules. `storage_sqlite.rs` is a persistence adapter: it only issues SQL and maps rows to/from domain types, no business rules. If you find yourself validating input or making a business decision inside `grpc_handler.rs` or `storage_sqlite.rs`, move it into `service.rs`.

`src/tools/sqlite.rs` provides a single shared `SqlitePool`, capped at `max_connections(1)` (SQLite allows only one writer at a time), used by the changelog, sessions, and users storages — see `main.rs` for how the pool and services are assembled and registered with the tonic server. `sqlite::connect` also applies pending migrations from `migrations/` (via `sqlx::migrate!`) before returning the pool, so every table exists — including in the in-memory `sqlite::memory:` databases used by tests — before any storage touches it.

### Transactions: the transactor pattern (`src/tools/transactor/`)

When a `service.rs` method issues more than one storage call that must succeed or fail together — possibly across domains, e.g. `UsersService::finish_registration` creating an account, a user, and a session — it wraps them in a unit of work on an injected `Arc<dyn Transactor>`: `self.transactor.transaction(async { ... }).await`. The work commits if it returns `Ok` and rolls back if it returns `Err` (or is dropped); nested `transaction` calls become SQLite savepoints. Current users: `users::finish_registration`, `changelog::record` (size reservation + entry insert), `users::add_to_total_size` (account reservation + user total bump), `accounts::reserve_size` (quota check + account total bump), `scripts::enable` (enabled-scripts count check + insert), `scripts::update` (read-modify-write of `version`). Each domain error that's used with it needs a `From<TransactorError>` impl.

- `mod.rs` — the storage-agnostic `Transactor` trait (so services never see `sqlx` types), the generic `transaction` helper on `dyn Transactor`, and `FakeTransactor`, the test double `service.rs` tests use in place of a `mockall` mock (a mock's synchronous `returning` closure can't drive the async work it's handed). `FakeTransactor` runs the work directly and counts `commits()`/`rollbacks()` for assertions.
- `storage_sqlite.rs` — `SqliteTransactor`, which parks the open `sqlx::Transaction` in a tokio task-local for the duration of the work, and `acquire(&pool)`, which returns that transaction if one is active on the current task or a pooled connection otherwise. **Every `Sqlite*Storage` method must run its queries on `self.connection().await?` (a thin wrapper around `transactor::acquire`), never on `&self.pool` directly** — that's how storage calls join the caller's transaction without any change to their signatures, and with the single-connection pool, a storage using the pool directly from inside a unit of work would wait forever on the connection the transaction holds. For the same reason, never await anything that may itself be waiting for a database connection (e.g. a lock another request holds across its own storage calls) from inside a unit of work — acquire such locks before starting the transaction (see `changelog::record`'s `record_locks`).

### Plans and account quotas (`src/domains/plans/`)

Every account is on a plan (`accounts.plan_id`, a NOT NULL foreign key to `plans`), chosen at registration by `users::finish_registration` from the principal user's role: `plans::ADMIN_PLAN_ID` for the admin, `plans::FREE_PLAN_ID` otherwise. Plans are reference data seeded in `migrations/0001_create_users.sql` (`free`, `basic`, `admin`), not created at runtime. Each bounds `max_users`, `max_scripts` (enabled at once, across the account's users) and `max_size` (bytes, against `accounts.total_size`). `plans` has no `grpc_handler.rs`; it's only read in-process by `accounts`.

Quotas are enforced in `service.rs`, before anything is written, inside the caller's unit of work:

- **Size** — `changelog::record` calls `users::add_to_total_size` first, which calls `accounts::reserve_size`; that fails with `AccountsError::SizeQuotaExceeded` (surfaced as `UsersError::QuotaExceeded` → `ChangelogError::QuotaExceeded` → gRPC `RESOURCE_EXHAUSTED`) if the account would go over its plan's `max_size`.
- **Scripts** — `scripts::enable` counts the account's enabled scripts (`ScriptsStorage::count_enabled_for_account`) against `AccountsService::fetch_plan`'s `max_scripts`, failing with `ScriptsError::QuotaExceeded` (`RESOURCE_EXHAUSTED`). Re-enabling an already-enabled script short-circuits as a no-op before the check.
- **Users** — `max_users` isn't enforced yet: registration always creates a fresh single-user account, so there's no flow adding a user to an existing one.

### Users service and OPAQUE authentication (`src/domains/users/`, `src/tools/opaque/`)

Account authentication uses the OPAQUE asymmetric password-authenticated key exchange protocol (RFC 9807) instead of a traditional password hash: this server never receives a plaintext password or anything equivalent to one. Registration and login are each a two-step exchange, split across two RPCs (`StartRegistration`/`FinishRegistration`, `StartLogin`/`FinishLogin` in `buf.build/fyde-lab/api`'s `users/v1/users.proto`) because OPAQUE requires a response from the other party before the final message of either exchange can be computed. `UsersService::start_registration`/`finish_registration`/`start_login`/`finish_login` mirror this directly — there's no plain `create`/`login`.

`src/tools/opaque/` is a `PasswordHasher`-shaped adapter (same pattern as the `tools::clock`/`tools::uuid` providers) wrapping the actual protocol engine:

- `mod.rs` — the `OpaqueServer` trait (`registration_start`/`registration_finish`/`login_start`/`login_finish`), taking and returning serialized protocol messages (`Vec<u8>`) rather than typed `opaque-ke` values, so it stays free of that crate's generic ciphersuite machinery and mockable via `automock`. Synchronous, not `#[async_trait]`: none of these operations are CPU-heavy enough here to be worth a blocking thread — see below for why.
- `service.rs` — `DefaultOpaqueServer` and `FydeCipherSuite` (ristretto255 + 3DH/SHA-512 + Argon2id), the concrete ciphersuite both this server and `../sdk` must agree on. The `Ksf` (key-stretching function) type must match the client's, but the server-side code never actually calls it: key stretching in OPAQUE is a client-only operation (see `../sdk/CLAUDE.md`'s users crypto section for where it's actually configured and why).
- `storage_sqlite.rs` — `load_or_create_server_setup`, loading the server's persistent OPAQUE key material (`ServerSetup`, an AKE keypair plus an OPRF seed) from the single-row `opaque_server_setup` table, generating and persisting a fresh one on first boot. This must stay stable across restarts — every account's registration record and login exchange is computed relative to it — so `main.rs` loads it once at startup and threads it through as `Arc<dyn OpaqueServer>`, the same way `password_hasher` used to be.

`users::service.rs`'s `DefaultUsersService` holds the per-account "password file" a login needs (`User.opaque_record`, a serialized `opaque-ke` registration record, persisted by `SqliteUsersStorage` in the `opaque_record` column in place of `password_hash`), plus an in-memory, single-use `pending_logins` map correlating a `start_login` call with the `finish_login` call that completes it via a random `login_id` — necessary because gRPC calls are stateless and OPAQUE's login exchange needs three messages. This map isn't persisted (meaningless across a restart) and isn't bounded by a TTL yet — a login a client starts but never finishes leaks one entry; a known gap, not a pattern to build on. `ServerLogin::start` is called with `None` for an unknown username (an `opaque-ke` behavior, not something this server implements itself) so the response is indistinguishable from a real account's, closing the same username-enumeration side channel `DUMMY_LOGIN_PASSWORD` used to close for the old Argon2-based login.

The server has no documents domain of its own: it only relays opaque, client-encrypted changelog entries (`encrypted_content`) via `changelog`. Document content and metadata are assembled, encrypted, and decrypted entirely client-side, in `../sdk`'s `documents` module.

### Testing: `service.rs` tests use `mockall`, not real storage

**`service.rs` business logic must be tested only against `mockall`-generated mocks of its dependency traits, never against a real storage/service implementation.** Every domain's `*Storage` trait (`ChangelogStorage`, `UsersStorage`, `SessionsStorage`) is `#[async_trait]` plus `#[cfg_attr(test, mockall::automock)]`, and `service.rs` tests build the service under test from the generated `Mock*Storage` type instead of a real `Sqlite*Storage` — see `sessions/storage_sqlite.rs` + `sessions/service.rs` for the reference pattern (a `Mutex`-backed map/list captured by the mock's `.returning()` closures fakes the real storage's persistence semantics). `SessionsService` itself is also `automock`-able, since `users/service.rs` depends on it as a cross-domain dependency and going through a real `DefaultSessionsService` would transitively hit real `SqliteSessionsStorage`. Likewise `tools::opaque::OpaqueServer`: `users/service.rs` tests drive `MockOpaqueServer` rather than `DefaultOpaqueServer`, both because real OPAQUE crypto has no place in a storage-level test and because `DefaultOpaqueServer` requires a `ServerSetup` `users/service.rs` has no business constructing. `storage_sqlite.rs` files are the exception: their own tests exercise the real SQLite adapter, which is correct there — never in `service.rs`. `tools::opaque::service.rs`'s own tests are a second, analogous exception (real `opaque-ke` calls, not a `PasswordHasher`-style mock) — see `grpc_handler.rs`'s tests for the closest thing to end-to-end coverage of the full exchange, driving real client-side `opaque-ke` calls against the real handler.

### Testing: `Fake*` builders for fixture data

Every domain struct in a `models.rs` that isn't itself a request/input type passed into a `Service` trait method (i.e. every entity a domain returns rather than takes as a parameter — `ChangelogEntry`, `Session`, `User`, `LoggedInUser`; not `NewSession`/`NewUser`) has a matching `Fake*` builder in the same file, behind `#[cfg(test)]`: `FakeChangelogEntry`, `FakeSession`, `FakeUser`, `FakeLoggedInUser`. `FakeX::new()` fills every field with random-but-plausible data (via `src/testing.rs`'s primitives — `random_bytes`, `random_hex`, `random_username`, `random_device_name`, `random_past_timestamp`, all backed by `Uuid::new_v4()` rather than a dedicated `rand` dependency), `.with_<field>(value)` overrides one field at a time, and `.build()` consumes the builder into the real struct. Use these instead of hand-writing struct literals in new tests. Where one entity embeds another's id (`LoggedInUser.session.user_id` must equal `LoggedInUser.user.id`), the builder keeps them in sync by default (see `FakeLoggedInUser::new`/`with_user` in `users/models.rs`) — don't bypass that by constructing the embedded struct separately unless the test specifically wants an incoherent pair. `Fake*` types and their builder methods are `pub(crate)`, re-exported from `mod.rs` only when another domain's tests need them (e.g. `sessions::FakeSession` used by `users/models.rs`); don't export one pre-emptively before something outside its own file needs it, since an unused `pub(crate) use` fails the crate's clean-clippy bar.

### Logging (`src/tools/logging.rs`)

`main.rs` calls `fyde_server::init_logging` (`tools::logging::init`) once at startup, before anything else: a `tracing_subscriber::fmt` subscriber on stdout, filtered by `RUST_LOG` and formatted per `LOG_FORMAT` (ANSI colors only on a terminal, never with `NO_COLOR`). An invalid `RUST_LOG` or `LOG_FORMAT` fails startup instead of silently logging less. `spawn_test_server` never installs a subscriber — its caller owns the process's logging.

Every RPC is logged by a `tower_http` `TraceLayer` wired in `lib.rs`'s `serve`, outermost (before `AuthLayer`, so rejected calls are logged too), with the callbacks in `tools::logging`:

- `make_span` opens an `rpc{id, method, user_id, latency_ms}` span around the whole call, response body included, so every line logged while serving it — handlers' own error logs too — carries the same random `id`. `user_id` is recorded by `tools::auth` once the session resolves; `latency_ms` (time to response headers) by `on_response`. **Never add request headers to the span**: `authorization` carries the session token.
- Exactly one `rpc finished` line per call, with `grpc.code`/`grpc.message`/`stream_ms`: from `on_response` for a Trailers-Only response (every error tonic returns from a unary call), otherwise from `on_eos` once the trailers are sent. Its level follows the code, mirroring go-grpc-middleware's defaults: caller mistakes (`InvalidArgument`, `NotFound`, `Unauthenticated`, ...) are `INFO`, refusals (`PermissionDenied`, `ResourceExhausted`, `FailedPrecondition`, ...) `WARN`, server faults (`Internal`, `Unknown`, `Unavailable`, `DataLoss`, `Unimplemented`) `ERROR`. A stream the client drops mid-way (e.g. a `ConsumeSince` live tail) gets no finishing line. `on_failure` only logs transport/body errors, since non-`Ok` codes are already covered.

Handlers still log the detail of a server fault themselves, before mapping it to a generic `Status::internal`, since that detail never reaches the client. Use structured fields, not interpolation: `tracing::error!(error = %err, %script_id, "failed to fetch script")`, never `tracing::error!("failed to fetch script {id}: {err}")` — `LOG_FORMAT=json` turns each field into its own JSON key.

### Errors

Each domain's `mod.rs` defines its own `thiserror` enum (`ChangelogError`, `SessionsError`, `UsersError`, plus `UuidError` in `src/tools/uuid/`), each with a `Storage(String)` variant covering persistence failures.

**Every error must be wrapped with a context message before it's returned** — not a bare `err.to_string()`. The `storage_err` helpers in `storage_sqlite.rs` currently do just that (e.g. `sessions/storage_sqlite.rs:12`, `changelog/storage_sqlite.rs:12`); that's a known gap, not a pattern to copy. Prefer `UsersError::Storage(format!("failed to insert user: {err}"))` over `UsersError::Storage(err.to_string())`. See `../sdk/CLAUDE.md`'s Errors section for an `ErrorContext`/`.context()` helper worth mirroring here.

### Input validation

**Every public `Service` trait method must validate all of its input before doing anything else with it**, since `service.rs` is the only layer allowed to hold business rules (see the layering section above) and `grpc_handler.rs` must stay a pure translation adapter. Validation is not optional or best-effort — treat every field on every request type as untrusted, including fields that are already opaque ciphertext from this server's perspective (e.g. `content`, `dek`, `metadatas`, `encrypted_content`): the server can't validate their plaintext meaning, but it must still bound their size and shape.

At minimum, check for each field:

- **Size** — every byte vector, string, and collection has an explicit upper bound (and a lower bound where empty is invalid, e.g. a username or an id); reject before the value reaches storage or is echoed back to another client.
- **Bounds** — every numeric or ordinal field (ids, offsets, counts, timestamps) is checked against its valid range; don't rely on the database or downstream deserialization to reject an out-of-range value.
- **Encoding** — every string field that must be UTF-8, ASCII, hex, base64, or a specific charset (usernames, device names, ids) is validated as such rather than accepted as arbitrary bytes.
- **Emptiness/presence** — required fields are checked for presence/non-empty explicitly rather than assumed from the proto message's defaults.

Return the domain's own error enum (e.g. `UsersError::InvalidInput(String)` — add a variant if the domain doesn't have one yet) with a message naming the field and the constraint violated, never a generic/opaque failure. Validation belongs in `service.rs`, tested via the `mockall`-based unit tests described above (no real storage needed to exercise a rejection path) — don't scatter validation into `grpc_handler.rs` or `storage_sqlite.rs`, and don't skip it because "the client already validates this": the client is untrusted.

**Every `Service` trait method takes a single struct parameter bundling all of its inputs** (e.g. `NewUser`, `StartLogin`, `FinishChangePassword` in `domains/users/models.rs`), rather than a list of loose arguments — this is what lets the struct carry its own validation. Use the [`garde`](https://docs.rs/garde) crate for that validation: derive `garde::Validate` on the struct and annotate each field with `#[garde(...)]` rules (`length`, `range`, `custom(fn_name)` for anything garde doesn't cover natively, `skip` for fields that are trusted/internal rather than client-supplied — e.g. a `user_id` sourced from the caller's authenticated session, or a byte count computed server-side). At the top of the method body, call `input.validate()` and map a `garde::Report` into the domain error (see `domains/users/service.rs`'s `invalid_input` helper) before destructuring the struct. Domain-specific charset/format checks that garde has no built-in rule for (e.g. `username`'s ASCII-plus-`_-.` charset) go in a small `fn(&T, &()) -> garde::Result` passed to `custom(...)`, colocated with the struct in `models.rs`.
