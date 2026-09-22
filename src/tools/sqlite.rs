use std::str::FromStr;

use sqlx::{
    SqlitePool,
    sqlite::{SqliteConnectOptions, SqlitePoolOptions},
};

/// Connects to the SQLite database at `url`, creating the database file if
/// it doesn't already exist, and applies any pending migrations from the
/// `migrations/` directory.
///
/// `url` accepts any `sqlx` SQLite connection string, e.g. `sqlite://fyde.db`
/// or `sqlite::memory:`. The returned pool is meant to be shared by every
/// storage that persists to this database.
pub async fn connect(url: &str) -> Result<SqlitePool, sqlx::Error> {
    let options = SqliteConnectOptions::from_str(url)?
        .create_if_missing(true)
        .foreign_keys(true);

    // SQLite only supports a single writer at a time, so a single pooled
    // connection avoids lock-contention errors under concurrent writes.
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(options)
        .await?;

    sqlx::migrate!()
        .run(&pool)
        .await
        .map_err(|err| sqlx::Error::Migrate(Box::new(err)))?;

    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connect_applies_migrations_to_an_in_memory_database() {
        let pool = connect("sqlite::memory:").await.unwrap();

        // A query against a table only migrations create confirms they
        // actually ran, rather than merely returning a connected pool.
        sqlx::query("SELECT * FROM changelog")
            .fetch_all(&pool)
            .await
            .unwrap();
        sqlx::query("SELECT * FROM users")
            .fetch_all(&pool)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn connect_creates_the_database_file_if_missing() {
        let path =
            std::env::temp_dir().join(format!("fyde-server-test-{}.db", uuid::Uuid::now_v7()));
        let url = format!("sqlite://{}", path.display());

        let pool = connect(&url).await.unwrap();
        drop(pool);

        assert!(path.exists());
        std::fs::remove_file(&path).unwrap();
    }
}
