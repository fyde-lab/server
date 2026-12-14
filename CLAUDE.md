# CLAUDE.md

`fyde-server` is the Rust gRPC backend (tonic + Postgres) for fyde, and the source of truth
for the protobuf definitions every client uses (`protos/`). Sibling checkouts: `../sdk`
(client library; a path dev-dependency here, used by `tests/`), `../scripts`, `../application`.

## Commands

```sh
cargo build                 # also compiles protos/ (tonic-prost-build in build.rs)
cargo test [name]           # needs a reachable Postgres (see below)
cargo fmt
cargo clippy --all-targets -- -D warnings   # what CI runs (also: cargo deny check, see deny.toml)
cargo run                   # gRPC on 0.0.0.0:40051, admin MCP on 0.0.0.0:40052/mcp
task lint-protos            # = cd protos && buf lint
```

- Dev shell: `shell.nix` via direnv (`rustc`, `protoc`, `buf`, and the sdk's native build deps:
  webkitgtk, BoringSSL's toolchain...). nixpkgs and rust-overlay are pinned by commit and hash in
  `shell.nix`; the Rust version is `rust-toolchain.toml`'s (kept on `../sdk`'s), which `shell.nix`,
  CI and the `Dockerfile` all use. The tests' `fyde-sdk` dev-dependency is the sdk repo's
  `master`, pinned to a commit in `Cargo.lock` (`cargo update -p fyde-sdk` to bump it). It's built
  against this repo's `protos/`, not the BSR's (`.cargo/config.toml` sets the sdk `build.rs`'s
  `FYDE_PROTO_DIR`), so the suite drives the protocol this checkout serves. A breaking proto change
  therefore needs its sdk counterpart: point the dev-dependency at that sdk branch until it lands,
  then back at `master`.
- Runtime env: `DATABASE_URL` (default `postgres://postgres@127.0.0.1:5432/fyde`, created if
  missing; migrations in `migrations/` apply on connect), `RUST_LOG` (default `info`),
  `LOG_FORMAT` (`text`|`json`), `FYDE_ADMIN_USERNAME` (the account registering this username
  is made an admin, on the admin plan; unset, no new account is: registration is open, so
  "first account is admin" would hand a fresh deployment to whoever registers first — that
  mode, `AdminBootstrap::FirstUser`, is only for `spawn_test_server`), `FYDE_MCP_ADDR`
  (admin MCP server's address, default `0.0.0.0:40052`, `off` disables it). An invalid
  `RUST_LOG`/`LOG_FORMAT`/`FYDE_MCP_ADDR` fails startup.
- Tests: unit tests are inline (`#[cfg(test)] mod tests`); the end-to-end suite is `tests/`
  (see Testing below).
  Storage and `grpc_handler.rs` tests create a throwaway, migrated database per test via
  `tools::postgres::TestDatabase` (keep the guard alive while the pool is used).
  `TEST_DATABASE_URL` defaults to `postgres://postgres@127.0.0.1:5432/postgres` — use
  `127.0.0.1`, not `localhost` (may resolve to `::1` and hit another `pg_hba.conf` rule). The
  role must be able to `CREATE DATABASE`. CI uses `postgres:16`.

## Protos (`protos/`)

One buf module, published by CI on every push to `master` to `buf.build/fyde-lab/api`, which
is where `../sdk` fetches it from. This server compiles `protos/` directly, so a proto change
and its implementation land in the same commit. A proto change is done only when `buf lint`
passes; CI also runs `buf breaking` against the PR base, so breaking changes fail.

## Architecture

`src/lib.rs`'s `serve` builds the shared `PgPool` (`tools::postgres`) and services, and
registers them with tonic, under `ServerLimits` (30 s request timeout, which doesn't cut a
flowing stream; 64 calls and 128 HTTP/2 streams per connection; 30 s keepalive pings). Domains
live in `src/domains/<name>/`:

- `models.rs` — plain structs (no logic). Error enum + `Result` alias live in `mod.rs`.
- `mod.rs` — re-exports, error enum, and the `Service` trait other code depends on.
- `service.rs` — `Default*Service`: **all business logic** (validation, ids, rules,
  orchestration). Depends only on injected `Arc<dyn Trait>`s.
- `storage_postgres.rs` — `*Storage` trait + Postgres impl: SQL and row mapping only.
- `grpc_handler.rs` — proto ↔ domain translation and `server(Arc<dyn Service>)`, nothing else.

Not every domain has every layer: `sessions`, `accounts`, `plans`, `audit`, `stats` have no
gRPC handler (in-process only); `admin` and `usage` have no storage (they orchestrate other domains'
services); `status` is the gRPC health service; `errors` turns `validator` errors and
domain errors into localized, sanitized gRPC statuses. If you find a business decision in a
handler or storage file, move it to `service.rs`.

Schema: only via new files in `migrations/` (never in storage code). Native Postgres types:
`UUID` ids (`uuid::Uuid`), `BYTEA`, `BIGINT` (decoded as `i64`; Postgres won't decode
`INTEGER` into `i64`), `BOOLEAN`, timestamps as Unix seconds in `BIGINT`. `$1` placeholders.

### Transactions (`src/tools/transactor/`)

- Several storage calls that must succeed or fail together go inside
  `self.transactor.transaction(async { ... }).await` (commit on `Ok`, rollback on `Err`/drop;
  nesting = savepoints). Domain errors used there need `From<TransactorError>`.
- **Every `Postgres*Storage` method runs queries on `self.connection().await?`, never on
  `&self.pool`** — that's how it joins the caller's transaction.
- Every unit of work takes one global `pg_advisory_xact_lock`, so units are serialized. In a
  process, units first queue on `PostgresTransactor`'s own mutex, so waiting ones hold no pool
  connection (they'd starve every other query, `tools::auth`'s included). Never
  await, inside a unit of work, something that may wait on another unit (take such locks
  first — see `changelog::record`'s `record_locks`).
- A failed statement aborts the Postgres transaction: don't catch a storage error inside a
  unit of work and keep querying — wrap the fallible part in a nested `transaction`.
- Tests use `FakeTransactor` (counts `commits()`/`rollbacks()`), not a mock.

### Domain notes

- **users / OPAQUE** (`tools/opaque/`) — the server never sees a password. Registration and
  login are each two RPCs (`Start*`/`Finish*`). `FydeCipherSuite` (ristretto255 + 3DH/SHA-512 +
  Argon2id) must match `../sdk`'s; key stretching is client-only. The `ServerSetup` in
  `opaque_server_setup` must stay stable across restarts. Unknown usernames still get an
  indistinguishable `ServerLogin::start(None)` response. `pending_logins` is an in-memory,
  single-use map: an entry expires after `PENDING_LOGIN_TTL` (5 min), and at
  `MAX_PENDING_LOGINS` (10 000) `start_login` evicts the oldest rather than refuse a login.
- **users / recovery keys** — at most one per user (`users.recovery_*` columns, NULL together),
  set/regenerated by `SetRecoveryKey`, removed by `DeleteRecoveryKey`. The key is a BIP39
  mnemonic that stays client-side: the server stores only the SHA-256 of the 32-byte
  `recovery_auth_key` the client derives from it (compared in constant time) and the master key
  encrypted under another derived key. `StartRecovery`/`FinishRecovery` are unauthenticated and
  stateless (both re-check the auth key; every failure is `InvalidCredentials`);
  `FinishRecovery` replaces the OPAQUE record + master key, revokes all the user's sessions and
  opens one, in one unit of work. The recovery key survives password changes and recovery.
- **sessions** — the database keeps only each token's SHA-256 (`token_digest`, column
  `token_digest`): `create` returns the token itself once, `fetch_by_token` hands back the one
  presented, and listed sessions carry the digest. Test fixtures inserting a session row must
  store `token_digest(token)`.
  Sessions are soft-deleted: logout and every revocation set `revoked_at` and drop the
  token's digest (a CHECK keeps the two together), keeping the row, so a session id is never
  reused and stays a valid reference. Every read sees open sessions only (`revoked_at IS
  NULL`). Rows are hard-deleted only with their user (`delete_all_for_user`, the last child
  `user_deletion` erases).
  Admin sessions (`sessions.admin`, opened by `FinishLogin` with `admin_session`, admins only)
  don't count toward the plan's session limit nor `usage`, and `SetUserRole` closes them when it
  demotes an admin. No session expires, admin or not: it lasts until logout or revocation.
- **users / password change** — `FinishChangePassword` replaces the OPAQUE record + master
  key (required, non-empty) and closes every other session of the user, in one unit of work;
  the calling session stays open. It only needs a session: the old password is checked
  client-side, not proven to the server.
- **user_deletion** (`user_deletion.v1.UserDeletionService`) — no storage: erases a
  user and everything it holds through each owning domain (sessions, `user_scripts`, changelog
  entries, the user row with its OPAQUE record, master and recovery keys, its size released from
  its account), in one unit of work per user (`erase`). **A holder takes its account along**
  (`Role::holds_account`: an `account_holder` or an `admin`): first each of the account's
  `account_user`s is moved to a new `free` account it holds (`users::move_to_account` with no
  account, its size moving along without a quota check), listed a page at a time from offset 0;
  then the holder is erased and the emptied account deleted (`accounts::delete`), all in the same
  unit of work. Erasing an account user keeps its account. A user deleting itself
  (`StartDeleteUser`/`FinishDeleteUser`) first proves its password again with
  `users`' password check (an OPAQUE login exchange for the session's user whose `login_id` can
  never finish a login, nor another user's check), and is then **only marked deleted**
  (`users.deleted_at`, `users::mark_deleted`), every session it had revoked in the same unit of
  work, so `tools::auth` refuses them with `UNAUTHENTICATED` like any revoked one (it reads no
  user for that) and an open `ConsumeSince` ends at its next session check. Its username reads
  as unknown to login and recovery, both re-checking it inside the unit of work opening their
  session, so a login started before the mark opens none. The purge job (`user_deletion::start_purge_job`, started by
  `serve`, a pass at start then every `PURGE_INTERVAL`) erases every marked user, listing them
  `PURGE_BATCH` at a time; one that fails is logged and skipped for the rest of the pass (left
  out of its next listings, so it never holds back the others), and stays marked for the next
  pass. Until then the username stays taken. `admin`'s `DeleteUser` erases at once
  (`delete_user`, the same erasure). A wrong password is `PERMISSION_DENIED`, never
  `UNAUTHENTICATED` (clients read that as a dead session); an admin can't delete itself, nor change a marked user's role, so
  the purge never erases an admin (both `FAILED_PRECONDITION`). Reports are kept: never linked
  to a user.
- **users / roles** — `users.role` is `admin`, `account_holder` or `account_user` (CHECK
  `users_role_known`, migration `0031`). Every account has exactly one holder, an
  `account_holder` or an `admin` (an admin holds its own account), named by
  `accounts.principal_user_id`, and any number of `account_user`s. Registration makes an
  `account_holder` (or an `admin`, per `AdminBootstrap`) of a new account. `users.v1` only tells
  admins apart (`ROLE_USER` for both others); `admin.v1`'s `UserRole` has all three. Only
  `admin`'s `MoveUserToAccount` makes an account user (`users::move_to_account`: sets
  `users.account_id` + role and moves the user's `total_size` from one account to the other
  with `accounts::release_size`/`add_size`, the latter never checking the plan; with no account
  it creates a `free` one the user holds). `SetUserRole` only promotes a holder to admin or
  demotes an admin to holder (no-op if unchanged): `ACCOUNT_USER` is `INVALID_ARGUMENT`, an
  account user target `FAILED_PRECONDITION`.
- **accounts / plans** — every user belongs to an account; registration creates account +
  user + session in one transaction. Plans (`free`, `basic`, `admin`) are seeded; admins create
  or replace plans with `SetPlan` (`max_users` must be 1). Quotas are enforced in `service.rs` inside the caller's unit of work: size
  (`changelog::record` → `users::add_to_total_size` → `accounts::reserve_size`), enabled
  scripts (`scripts::enable`), open sessions (`users::finish_login` returns
  `SessionLimitReached` as a normal response; the client retries with `replace_session_id`).
  `max_users` is not enforced (`MoveUserToAccount` may put more users in an account).
- **admin** (`admin.v1.AdminService`) and **clients** (`clients.v1.ClientsService`) are
  admin-only. Access is enforced once in `tools::auth` for every path under
  `ADMIN_PATH_PREFIXES` (role re-read on every call). Never add an admin RPC to a public
  service; never re-check the role in a handler. An admin can't change its own role or delete
  itself, nor delete the account it belongs to.
  `DeleteAccount` (`AdminService::delete_account`) deletes the account's holder (its
  `principal_user_id`, when it's one of its users) through `user_deletion::delete_user` (nested,
  savepoints), which deletes the account and re-homes its account users; an account without
  its holder is deleted alone (`accounts::delete` refuses one that still has users).
  `MoveUserToAccount` (`move_user_to_account`, one unit of work) moves a user into an account as
  an account user, or (empty `account_id`) into a new `free` account it holds, returning the
  resulting account id: refused (`FAILED_PRECONDITION`) for an admin, a user already in that
  account, or the holder of an account with other users; moving the sole user of an account
  deletes that emptied account.
  Writing scripts and icons is admin-only too: `scripts.v1`/`icons.v1` only read (and
  enable/disable) them, and `AdminService`'s `CreateScript`/`UpdateScript`/`CreateIcon` write
  them through the `scripts`/`icons` services, after validating every field in
  `admin/models.rs` (`ScriptContent`). An admin updates any script, whoever owns it.
  `admin` lists users (filters on role/plan, sorts), scripts (owner/type/visibility/name),
  accounts and every session server-wide, and reads one account with its usage.
- **audit** — the admin audit trail (`audit_events`), listed by `ListAuditEvents`. Recorded by
  the transports once a call is answered, never by a handler: `tools::auth`'s middleware for
  every call under `ADMIN_PATH_PREFIXES` made with a session (refused ones included, with their
  code), and `mcp::AdminTools::call_tool` (method `mcp/<tool>`). `AuditService::record` keeps
  only actions (reads, `Get*`/`List*`/`get_*`/`list_*`, aren't stored). A handler names its
  target with `auth::audit_target(&request, id)` (or `auth::AuditTarget::of` before consuming
  the request, `.set(id)` once it's created). A failed recording is logged, never fails the call.
- **stats** — one sample of `admin`'s `GetStats` counters per UTC day (`stats_samples`), taken
  by `lib.rs`'s hourly `sample_stats` job (`AdminService::record_stats_sample`, a no-op once
  today has one), listed by `GetStatsHistory`.
- **No attributes domain** — the server holds no attribute definitions (nor values): the
  defaults are compiled into `fyde-sdk`, and each user's own travel as client-encrypted
  changelog entries. Migration `0030` dropped the former `attributes` table.
- **changelog** — blind relay of client-encrypted entries; there is no documents domain here.
  Scoped per user: `consume_since` takes the session's user (never caller-supplied) and
  streams only that user's entries, from history (`list_since` filters on `user_id`) and the
  live tail alike — another user's are both a leak and undecryptable to the caller. The live
  tail is one broadcast channel per streaming user (`LiveEntries`), so a busy user never makes
  another's stream lag; history is streamed a page at a time behind a bounded channel. A
  stream re-checks its session every `SESSION_CHECK_INTERVAL` (15 s) and ends with
  `UNAUTHENTICATED` once it's revoked: `tools::auth` only vets the call opening it.
  `CountSince` (unary, `count_since`) counts, scoped the same way, the entries a
  `ConsumeSince` from the same cursor would replay as of now, so a client can show its
  replay's progress; both parse the id with the handler's `parse_since`.
  Entries aren't chained: each carries the session that recorded it (`session_id`, set by
  `record` from the request's session, never client-supplied, returned by `ConsumeSince`), and
  clients order and dedupe each session's entries by a sequence number inside the encrypted
  content. That's why sessions are soft-deleted: an id is never reused and still names its
  entries once closed (`user_deletion` erases the entries before the sessions). `record`
  holds the user's `record_locks` lock until its entry is broadcast, so live entries go out in
  id order (a stream drops one at or before the last it sent). `PruneEntries` (`prune`) hard-deletes the caller's entries among the ids it's
  given and releases their size (`users::remove_from_total_size`) in one unit of work: only
  clients can tell a dead entry (superseded, or about a deleted subject) from a live one.
- **icons** — images other entities point at by id (a script's `icon_id`), stored in clear and
  readable by any signed-in user, created only by admins (`admin.v1`'s `CreateIcon`).
  Immutable once created, so clients cache them by id for good; `create` dedups by SHA-256 of
  the content (same image → same id). Max 1 MiB. Not linked to any user: the table has no
  creator column. `scripts` checks an `icon_id` exists (`IconsService::exists`) on
  create/update.
- **reports** (`reports.v1.ReportsService`) — `UploadReport` stores a report a client generated
  after running a script (a JSON object stored as sent, optional user note, device type, client
  id, script id + version, duration). Requires a session but is **never linked to a user**: the
  handler only checks a session exists, `UploadReport` has no user field and the table no
  user/account/session column. `script_id` doesn't reference `scripts`, so reports outlive it.
  Uploads are rate limited per session (`MAX_UPLOADS_PER_WINDOW` per `UPLOAD_WINDOW`, in memory:
  `UploadReport.uploader_session_id` is that key only, never stored), `RESOURCE_EXHAUSTED` past it.
  Admins read them through `admin.v1`'s `ListReports` (newest first, without content; filters on
  script, device type and the content's top-level `outcome`, which storage reads with its
  `error_code` from the JSON) and `GetReport`.
- **mcp** (`domains/mcp/`) — an MCP server (rmcp, streamable HTTP, stateless, JSON
  responses) on its own port, exposing administration to AI agents: one tool per
  `admin.v1`/`clients.v1` RPC, plus what the admin panel reads elsewhere (`get_script`
  with its source, `get_icon`). A transport adapter like a
  `grpc_handler.rs` (`handler.rs` tools, `models.rs` JSON shapes): no business logic, it
  calls the same services. **Adding an admin RPC means adding its tool too.** Every HTTP
  request must carry `authorization: Bearer <session token>` of an admin, checked per
  request in `server.rs`'s `require_admin` (role re-read, like `tools::auth`): 401/403
  otherwise. Any `Origin` header is refused (no browser use); `Host` isn't checked (the
  bearer token is the guard). Domain failures are tool errors (`isError`, message shown
  to the model); storage faults are logged and answered generically.
- **usage** — reads each figure from its owning domain; the user always comes from the
  session, never the request.

## Rules

**Input validation.** Every public `Service` method validates all input first, in
`service.rs` — treat every field as untrusted, including opaque ciphertext: bound sizes
(min/max), numeric ranges, encodings/charsets, and presence. New or changed methods take a
single input struct deriving **`validator::Validate`** (`#[validate(length(..))]`,
`custom(function = "..")` for charset checks colocated in `models.rs`); call validation at the
top of the method and map failures to the domain's error (see `users/service.rs`'s `validate`
via `ErrorsService`, or `admin`'s `invalid_input`). Fields sourced from the
authenticated session or computed server-side need no rule. Return an error naming the field
and constraint.

**Errors.** Each domain has its own `thiserror` enum with a `Storage(String)` variant. Wrap
with context: `UsersError::Storage(format!("failed to insert user: {err}"))`, not
`err.to_string()`. Some `storage_err` helpers still take no context — don't copy that.
`unwrap`/`expect` (and `dbg!`, `todo!`) are denied outside tests (`[lints.clippy]`); a real
invariant gets a local `#[allow(.., reason = "..")]`.

**Logging** (`tools/logging.rs`). Every RPC gets one span (`rpc{id, method, user_id,
latency_ms}`) and one `rpc finished` line from the `TraceLayer` in `serve`; health checks are
not logged. **Never add request headers to the span** (`authorization` carries the session
token). Handlers log server-fault details themselves before returning a generic
`Status::internal`. Use structured fields: `tracing::error!(error = %err, %script_id, "...")`,
never string interpolation.

**Testing.**
- `service.rs` tests use only `mockall` mocks (`#[cfg_attr(test, mockall::automock)]` on
  `#[async_trait]` traits), never real storage — including cross-domain services
  (`MockSessionsService`) and `MockOpaqueServer`. Reference pattern:
  `sessions/storage_postgres.rs` + `sessions/service.rs`.
- Real adapters are tested only in `storage_postgres.rs`, `tools/opaque/service.rs`, and
  `grpc_handler.rs` (closest to end-to-end, with real client-side `opaque-ke`).
- `tests/*_test.rs` (end-to-end): each test starts a real server with `spawn_test_server` (its
  own throwaway Postgres database) and drives it with a real `fyde-sdk` `Client` through named
  steps (`tests/common/mod.rs`'s `Scenario::step`). Real OPAQUE/Argon2id makes them heavy and
  `tests/common`'s `wait_for` timeouts flaky under contention, so **every top-level test is
  `#[serial(e2e)]`** (`serial_test`'s file lock serializes across test binaries, unlike
  `--test-threads=1`). Suites using on-disk sdk storage call
  `fyde_sdk::use_in_process_keystore_for_tests`.
- Fixtures: returned entities have a `#[cfg(test)]` `Fake*` builder in their `models.rs`
  (`FakeUser::new().with_x(..).build()`, helpers in `src/testing.rs`); input structs don't.
  Builders keep embedded ids consistent (e.g. `FakeLoggedInUser`). Keep them `pub(crate)` unless
  needed outside the crate; re-export only when another file needs one (unused re-exports fail clippy).
