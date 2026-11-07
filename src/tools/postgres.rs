use std::ops::Deref;
use std::str::FromStr;

use sqlx::migrate::MigrateDatabase;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{AssertSqlSafe, Connection, PgConnection, PgPool, Postgres};
use uuid::Uuid;

/// The most connections a pool from [`connect`] opens at once. Units of
/// work are serialized against each other regardless of this, and only the
/// one running holds a connection (see `PostgresTransactor`), so it only
/// bounds how many plain, out-of-transaction storage calls run
/// concurrently.
const MAX_CONNECTIONS: u32 = 10;

/// The environment variable [`TestDatabase::create`] reads the server to
/// create its throwaway databases on from: any `sqlx` Postgres URL for a
/// role allowed to `CREATE DATABASE`. Its own database name (if any) is
/// only used to connect while creating and dropping them.
pub const TEST_DATABASE_URL_VAR: &str = "TEST_DATABASE_URL";

/// [`TEST_DATABASE_URL_VAR`]'s default: the local server's `postgres`
/// superuser. `127.0.0.1` rather than `localhost`, which commonly resolves
/// to `::1` first and so hits a different `pg_hba.conf` line.
pub const DEFAULT_TEST_DATABASE_URL: &str = "postgres://postgres@127.0.0.1:5432/postgres";

/// Connects to the Postgres database at `url`, creating the database if it
/// doesn't already exist, and applies any pending migrations from the
/// `migrations/` directory.
///
/// `url` accepts any `sqlx` Postgres connection string, e.g.
/// `postgres://fyde@127.0.0.1:5432/fyde`. The returned pool is meant to be
/// shared by every storage that persists to this database.
pub async fn connect(url: &str) -> Result<PgPool, sqlx::Error> {
    let options = PgConnectOptions::from_str(url)?;

    if !Postgres::database_exists(url).await? {
        let name = options.get_database().unwrap_or(options.get_username());
        let mut conn = PgConnection::connect_with(&options.clone().database("postgres")).await?;
        // Identifiers can't be bound as parameters; `name` comes from the
        // operator's `DATABASE_URL`, quoted (`"` doubled) as an identifier.
        // `template0` for the same reason as in `TestDatabase::create`.
        sqlx::raw_sql(AssertSqlSafe(format!(
            r#"CREATE DATABASE "{}" TEMPLATE template0"#,
            name.replace('"', r#""""#)
        )))
        .execute(&mut conn)
        .await?;
        conn.close().await?;
    }

    connect_with(options).await
}

async fn connect_with(options: PgConnectOptions) -> Result<PgPool, sqlx::Error> {
    let pool = PgPoolOptions::new()
        .max_connections(MAX_CONNECTIONS)
        .connect_with(options)
        .await?;

    sqlx::migrate!()
        .run(&pool)
        .await
        .map_err(|err| sqlx::Error::Migrate(Box::new(err)))?;

    Ok(pool)
}

/// A private, fully migrated database named `fyde-test-<random>`, created
/// on the server [`TEST_DATABASE_URL_VAR`] points at and dropped again when
/// this is dropped — for tests (here and in `../sdk`, through
/// `spawn_test_server`) that need a real database of their own. Derefs to
/// the [`PgPool`] connected to it.
///
/// Keep it alive for as long as anything uses its pool: dropping it drops
/// the database, terminating every connection still open on it.
pub struct TestDatabase {
    name: String,
    admin: PgConnectOptions,
    pool: PgPool,
}

impl TestDatabase {
    pub async fn create() -> Result<Self, sqlx::Error> {
        let url = std::env::var(TEST_DATABASE_URL_VAR)
            .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_string());
        let admin = PgConnectOptions::from_str(&url)?;
        let name = format!("fyde-test-{}", Uuid::new_v4().simple());

        let mut conn = PgConnection::connect_with(&admin).await?;
        // `name` is generated above, never caller-supplied, so splicing it
        // in (identifiers can't be bound as parameters) is safe. Copied from
        // `template0`, the pristine template, rather than the default
        // `template1`, which local customizations (or a stale collation
        // version after an OS upgrade) can make unusable as a source.
        sqlx::raw_sql(AssertSqlSafe(format!(
            r#"CREATE DATABASE "{name}" TEMPLATE template0"#
        )))
        .execute(&mut conn)
        .await?;
        conn.close().await?;

        match connect_with(admin.clone().database(&name)).await {
            Ok(pool) => Ok(Self { name, admin, pool }),
            Err(err) => {
                // Best effort: the creation error is the one worth reporting.
                let _ = drop_database(&admin, &name).await;
                Err(err)
            }
        }
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

impl Deref for TestDatabase {
    type Target = PgPool;

    fn deref(&self) -> &PgPool {
        &self.pool
    }
}

impl Drop for TestDatabase {
    fn drop(&mut self) {
        let admin = self.admin.clone();
        let name = std::mem::take(&mut self.name);

        // `Drop` can't await, and usually runs on a `#[tokio::test]`
        // runtime, which can't be blocked on from inside: drop the database
        // from a dedicated thread with its own runtime instead, waiting for
        // it so the database is gone by the time this returns.
        let dropped = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|err| format!("failed to build a runtime: {err}"))?;
            runtime
                .block_on(drop_database(&admin, &name))
                .map_err(|err| format!("failed to drop test database {name}: {err}"))
        })
        .join();

        match dropped {
            Ok(Ok(())) => {}
            Ok(Err(err)) => eprintln!("fyde-server: {err}"),
            Err(_) => eprintln!("fyde-server: test database cleanup thread panicked"),
        }
    }
}

/// Drops database `name`, terminating whatever connections (e.g. a test's
/// pool, not closed beforehand since `Drop` can't await) are still open on
/// it.
async fn drop_database(admin: &PgConnectOptions, name: &str) -> Result<(), sqlx::Error> {
    let mut conn = PgConnection::connect_with(admin).await?;
    // `name` comes from `TestDatabase::create`, never caller-supplied.
    sqlx::raw_sql(AssertSqlSafe(format!(
        r#"DROP DATABASE IF EXISTS "{name}" WITH (FORCE)"#
    )))
    .execute(&mut conn)
    .await?;
    conn.close().await
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn database_exists(name: &str) -> bool {
        let url = std::env::var(TEST_DATABASE_URL_VAR)
            .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_string());
        let mut conn = PgConnection::connect(&url).await.unwrap();
        let exists =
            sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
                .bind(name)
                .fetch_one(&mut conn)
                .await
                .unwrap();
        conn.close().await.unwrap();
        exists
    }

    #[tokio::test]
    async fn create_applies_migrations() {
        let db = TestDatabase::create().await.unwrap();

        // A query against a table only migrations create confirms they
        // actually ran, rather than merely returning a connected pool.
        sqlx::query("SELECT * FROM changelog")
            .fetch_all(db.pool())
            .await
            .unwrap();
        sqlx::query("SELECT * FROM users")
            .fetch_all(db.pool())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn dropping_a_test_database_deletes_it() {
        let db = TestDatabase::create().await.unwrap();
        let name = db.name.clone();
        assert!(name.starts_with("fyde-test-"));
        assert!(database_exists(&name).await);

        drop(db);

        assert!(!database_exists(&name).await);
    }

    /// `url` with its database name replaced by `name`, keeping its
    /// credentials, host and query parameters.
    fn url_with_database(url: &str, name: &str) -> String {
        let (base, query) = url.split_once('?').unwrap_or((url, ""));
        let authority = base.find("://").map_or(0, |i| i + 3);
        let base = match base[authority..].find('/') {
            Some(slash) => &base[..authority + slash],
            None => base,
        };
        match query {
            "" => format!("{base}/{name}"),
            query => format!("{base}/{name}?{query}"),
        }
    }

    #[tokio::test]
    async fn connect_creates_the_database_if_missing() {
        // Borrows a test database's name to get a unique one (and its
        // cleanup), then drops it to start from a missing database.
        let db = TestDatabase::create().await.unwrap();
        drop_database(&db.admin, &db.name).await.unwrap();
        let url = std::env::var(TEST_DATABASE_URL_VAR)
            .unwrap_or_else(|_| DEFAULT_TEST_DATABASE_URL.to_string());

        let pool = connect(&url_with_database(&url, &db.name)).await.unwrap();
        sqlx::query("SELECT * FROM users")
            .fetch_all(&pool)
            .await
            .unwrap();
        pool.close().await;

        assert!(database_exists(&db.name).await);
    }
}
