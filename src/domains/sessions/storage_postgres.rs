use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Row};

use crate::tools::transactor::{self, Connection};

use uuid::Uuid;

use super::{ListAllSessions, Result, Session, SessionsError};

fn storage_err(err: impl std::fmt::Display) -> SessionsError {
    SessionsError::Storage(err.to_string())
}

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `created_at` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(storage_err)?
        .as_secs() as i64)
}

/// Converts a `created_at` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

/// Low-level persistence operations for sessions, independent of any
/// business logic (token/id generation, ...).
///
/// Sessions are soft-deleted: revoking one keeps its row, with `revoked_at`
/// set and its token's digest dropped. Every read but the purge sees open
/// sessions only.
#[cfg_attr(test, automock)]
#[async_trait]
pub trait SessionsStorage: Send + Sync {
    /// Persists a fully-formed session, whose `token` must already be its
    /// token's digest.
    async fn insert(&self, session: &Session) -> Result<()>;

    /// Fetches the open session whose token has `digest` (see
    /// [`super::token_digest`]), or `None` if there's none. The returned
    /// session's `token` is that digest.
    async fn fetch_by_token_digest(&self, digest: &str) -> Result<Option<Session>>;

    /// Revokes, as of `at`, the open session whose token has `digest`,
    /// returning whether one was.
    async fn revoke_by_token_digest(&self, digest: &str, at: SystemTime) -> Result<bool>;

    /// Lists every open session of every user of the account `user_id`
    /// belongs to, oldest first.
    async fn list_by_user_account(&self, user_id: Uuid) -> Result<Vec<Session>>;

    /// Revokes, as of `at`, the open session matching `id`, returning
    /// whether one was.
    async fn revoke_by_id(&self, id: Uuid, at: SystemTime) -> Result<bool>;

    /// Lists every open session of `user_id`, oldest first.
    async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Session>>;

    /// Revokes, as of `at`, every open session of `user_id`, returning how
    /// many were.
    async fn revoke_by_user(&self, user_id: Uuid, at: SystemTime) -> Result<u64>;

    /// Revokes, as of `at`, every open admin session of `user_id`,
    /// returning how many were.
    async fn revoke_admin_by_user(&self, user_id: Uuid, at: SystemTime) -> Result<u64>;

    /// Hard-deletes every session of `user_id`, revoked ones included,
    /// returning how many rows were deleted. Only for deleting the user:
    /// every row referencing them must already be gone.
    async fn purge_by_user(&self, user_id: Uuid) -> Result<u64>;

    /// Counts every open session.
    async fn count(&self) -> Result<u64>;

    /// Lists every session of every user of `account_id`, oldest first.
    async fn list_by_account(&self, account_id: Uuid) -> Result<Vec<Session>>;

    /// Lists up to `input.limit` of the sessions whose name contains
    /// `input.device_name_contains` (every session if `None`), ignoring
    /// case, after skipping `input.offset`, newest first. Returns them
    /// alongside how many match in total.
    async fn list(&self, input: &ListAllSessions) -> Result<(Vec<Session>, u64)>;
}

/// A [`SessionsStorage`] backed by a Postgres database.
pub struct PostgresSessionsStorage {
    pool: PgPool,
}

impl PostgresSessionsStorage {
    /// `pool` is expected to already have the `sessions` table migrated onto
    /// it (see [`crate::tools::postgres::connect`]), and to be shared with the other
    /// storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            SessionsError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl SessionsStorage for PostgresSessionsStorage {
    async fn insert(&self, session: &Session) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at, admin) VALUES ($1, $2, $3, $4, $5, $6)",
        )
        .bind(session.id)
        .bind(session.user_id)
        .bind(&session.name)
        .bind(&session.token)
        .bind(to_unix_secs(session.created_at)?)
        .bind(session.admin)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch_by_token_digest(&self, digest: &str) -> Result<Option<Session>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, token_digest, created_at, admin FROM sessions \
             WHERE token_digest = $1 AND revoked_at IS NULL",
        )
        .bind(digest)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_session(row)?))
    }

    async fn revoke_by_token_digest(&self, digest: &str, at: SystemTime) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE sessions SET revoked_at = $2, token_digest = NULL \
             WHERE token_digest = $1 AND revoked_at IS NULL",
        )
        .bind(digest)
        .bind(to_unix_secs(at)?)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!("failed to revoke a session by token: {err}"))
        })?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_by_user_account(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let mut conn = self.connection().await?;
        // `id` breaks ties between sessions opened within the same second:
        // ids are UUIDv7, so they sort by creation time too.
        let rows = sqlx::query(
            "SELECT s.id, s.user_id, s.name, s.token_digest, s.created_at, s.admin FROM sessions s \
             JOIN users u ON u.id = s.user_id \
             WHERE u.account_id = (SELECT account_id FROM users WHERE id = $1) \
             AND s.revoked_at IS NULL \
             ORDER BY s.created_at, s.id",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!(
                "failed to list sessions of user {user_id}'s account: {err}"
            ))
        })?;

        rows.into_iter().map(row_to_session).collect()
    }

    async fn revoke_by_id(&self, id: Uuid, at: SystemTime) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE sessions SET revoked_at = $2, token_digest = NULL \
             WHERE id = $1 AND revoked_at IS NULL",
        )
        .bind(id)
        .bind(to_unix_secs(at)?)
        .execute(&mut *conn)
        .await
        .map_err(|err| SessionsError::Storage(format!("failed to revoke session {id}: {err}")))?;

        Ok(result.rows_affected() > 0)
    }

    async fn list_by_user(&self, user_id: Uuid) -> Result<Vec<Session>> {
        let mut conn = self.connection().await?;
        // `id` breaks ties, as in `list_by_user_account`.
        let rows = sqlx::query(
            "SELECT id, user_id, name, token_digest, created_at, admin FROM sessions \
             WHERE user_id = $1 AND revoked_at IS NULL ORDER BY created_at, id",
        )
        .bind(user_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!("failed to list sessions of user {user_id}: {err}"))
        })?;

        rows.into_iter().map(row_to_session).collect()
    }

    async fn revoke_by_user(&self, user_id: Uuid, at: SystemTime) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE sessions SET revoked_at = $2, token_digest = NULL \
             WHERE user_id = $1 AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(to_unix_secs(at)?)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!(
                "failed to revoke sessions of user {user_id}: {err}"
            ))
        })?;

        Ok(result.rows_affected())
    }

    async fn revoke_admin_by_user(&self, user_id: Uuid, at: SystemTime) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query(
            "UPDATE sessions SET revoked_at = $2, token_digest = NULL \
             WHERE user_id = $1 AND admin AND revoked_at IS NULL",
        )
        .bind(user_id)
        .bind(to_unix_secs(at)?)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!(
                "failed to revoke admin sessions of user {user_id}: {err}"
            ))
        })?;

        Ok(result.rows_affected())
    }

    async fn purge_by_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                SessionsError::Storage(format!(
                    "failed to delete sessions of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }

    async fn count(&self) -> Result<u64> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT COUNT(*) AS count FROM sessions WHERE revoked_at IS NULL")
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| SessionsError::Storage(format!("failed to count sessions: {err}")))?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        Ok(count as u64)
    }

    async fn list_by_account(&self, account_id: Uuid) -> Result<Vec<Session>> {
        let mut conn = self.connection().await?;
        // `id` breaks ties, as in `list_by_user_account`.
        let rows = sqlx::query(
            "SELECT s.id, s.user_id, s.name, s.token_digest, s.created_at, s.admin FROM sessions s \
             JOIN users u ON u.id = s.user_id \
             WHERE u.account_id = $1 AND s.revoked_at IS NULL \
             ORDER BY s.created_at, s.id",
        )
        .bind(account_id)
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            SessionsError::Storage(format!(
                "failed to list sessions of account {account_id}: {err}"
            ))
        })?;

        rows.into_iter().map(row_to_session).collect()
    }

    async fn list(&self, input: &ListAllSessions) -> Result<(Vec<Session>, u64)> {
        let offset = i64::try_from(input.offset).map_err(|err| {
            SessionsError::Storage(format!("invalid offset {}: {err}", input.offset))
        })?;
        let mut conn = self.connection().await?;
        // `strpos` rather than `LIKE`, so `_` and `%` match themselves.
        let total: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM sessions \
             WHERE revoked_at IS NULL \
             AND ($1::TEXT IS NULL OR strpos(lower(name), lower($1)) > 0)",
        )
        .bind(&input.device_name_contains)
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| SessionsError::Storage(format!("failed to count sessions: {err}")))?;

        let rows = sqlx::query(
            "SELECT id, user_id, name, token_digest, created_at, admin FROM sessions \
             WHERE revoked_at IS NULL \
             AND ($1::TEXT IS NULL OR strpos(lower(name), lower($1)) > 0) \
             ORDER BY created_at DESC, id DESC OFFSET $2 LIMIT $3",
        )
        .bind(&input.device_name_contains)
        .bind(offset)
        .bind(i64::from(input.limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| SessionsError::Storage(format!("failed to list sessions: {err}")))?;

        let sessions = rows
            .into_iter()
            .map(row_to_session)
            .collect::<Result<_>>()?;
        Ok((sessions, total as u64))
    }
}

fn row_to_session(row: sqlx::postgres::PgRow) -> Result<Session> {
    Ok(Session {
        id: row.try_get("id").map_err(storage_err)?,
        user_id: row.try_get("user_id").map_err(storage_err)?,
        name: row.try_get("name").map_err(storage_err)?,
        token: row.try_get("token_digest").map_err(storage_err)?,
        created_at: from_unix_secs(row.try_get("created_at").map_err(storage_err)?),
        admin: row.try_get("admin").map_err(storage_err)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresSessionsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresSessionsStorage::new(pool.clone());
        (storage, pool)
    }

    /// Inserts a fixture user row so sessions referencing `id` satisfy the
    /// `sessions.user_id` foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    fn session(token: &str, user_id: Uuid) -> Session {
        Session {
            id: Uuid::now_v7(),
            user_id,
            name: "Pierre's iPhone".to_string(),
            token: token.to_string(),
            created_at: from_unix_secs(1_700_000_000),
            admin: false,
        }
    }

    /// When the tests' revocations happen.
    const REVOKED_AT: i64 = 1_700_000_500;

    /// The row `id` left behind: its `revoked_at` and token digest.
    async fn stored_row(pool: &PgPool, id: Uuid) -> (Option<i64>, Option<String>) {
        sqlx::query_as("SELECT revoked_at, token_digest FROM sessions WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
    }

    fn admin_session(token: &str, user_id: Uuid) -> Session {
        Session {
            admin: true,
            ..session(token, user_id)
        }
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_session_by_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);

        storage.insert(&session).await.unwrap();

        let fetched = storage.fetch_by_token_digest("a-token").await.unwrap();

        assert_eq!(fetched, Some(session));
    }

    #[tokio::test]
    async fn fetching_an_unknown_token_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_token_digest("nope").await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn revokes_a_session_by_token_keeping_its_row_without_the_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);
        storage.insert(&session).await.unwrap();

        let revoked = storage
            .revoke_by_token_digest("a-token", from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert!(revoked);
        assert_eq!(
            storage.fetch_by_token_digest("a-token").await.unwrap(),
            None
        );
        assert_eq!(
            stored_row(&pool, session.id).await,
            (Some(REVOKED_AT), None)
        );
        assert!(storage.list_by_user(user_id).await.unwrap().is_empty());
        assert!(
            storage
                .list_by_user_account(user_id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(storage.count().await.unwrap(), 0);
        // Revoked once: a second revocation finds nothing open.
        assert!(
            !storage
                .revoke_by_id(session.id, from_unix_secs(REVOKED_AT + 1))
                .await
                .unwrap()
        );
        assert_eq!(
            stored_row(&pool, session.id).await,
            (Some(REVOKED_AT), None)
        );
    }

    #[tokio::test]
    async fn revoking_an_unknown_token_returns_false() {
        let (storage, _pool) = storage().await;

        let revoked = storage
            .revoke_by_token_digest("nope", from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert!(!revoked);
    }

    #[tokio::test]
    async fn lists_a_users_account_sessions_oldest_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let teammate_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        // `insert_fixture_user` gives each user an account sharing its id:
        // the teammate joins `user_id`'s account instead.
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id) VALUES ($1, $2, $3, $4, $5)",
        )
        .bind(teammate_id)
        .bind(format!("user-{teammate_id}"))
        .bind(vec![1u8, 2, 3])
        .bind(1_700_000_000_i64)
        .bind(user_id)
        .execute(&*pool)
        .await
        .unwrap();
        let mut newer = session("newer", user_id);
        newer.created_at = from_unix_secs(1_700_000_200);
        let mut teammates = session("teammates", teammate_id);
        teammates.created_at = from_unix_secs(1_700_000_100);
        let older = session("older", user_id);
        storage.insert(&newer).await.unwrap();
        storage.insert(&teammates).await.unwrap();
        storage.insert(&older).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();

        let listed = storage.list_by_user_account(user_id).await.unwrap();

        assert_eq!(listed, vec![older, teammates, newer]);
    }

    #[tokio::test]
    async fn revokes_a_session_by_id_keeping_its_row_without_the_token() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let session = session("a-token", user_id);
        storage.insert(&session).await.unwrap();

        let revoked = storage
            .revoke_by_id(session.id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert!(revoked);
        assert_eq!(
            storage.fetch_by_token_digest("a-token").await.unwrap(),
            None
        );
        assert_eq!(
            stored_row(&pool, session.id).await,
            (Some(REVOKED_AT), None)
        );
    }

    #[tokio::test]
    async fn revoking_an_unknown_id_returns_false() {
        let (storage, _pool) = storage().await;

        let revoked = storage
            .revoke_by_id(Uuid::now_v7(), from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert!(!revoked);
    }

    #[tokio::test]
    async fn lists_only_a_users_own_sessions_oldest_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let mut newer = session("newer", user_id);
        newer.created_at = from_unix_secs(1_700_000_100);
        let older = session("older", user_id);
        storage.insert(&newer).await.unwrap();
        storage.insert(&older).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();

        let listed = storage.list_by_user(user_id).await.unwrap();

        assert_eq!(listed, vec![older, newer]);
    }

    #[tokio::test]
    async fn revokes_every_open_session_of_a_user_and_counts_the_rest() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        storage.insert(&session("one", user_id)).await.unwrap();
        storage.insert(&session("two", user_id)).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();
        assert_eq!(storage.count().await.unwrap(), 3);

        let revoked = storage
            .revoke_by_user(user_id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert_eq!(revoked, 2);
        assert_eq!(storage.count().await.unwrap(), 1);
        assert!(storage.list_by_user(user_id).await.unwrap().is_empty());
        // Already revoked: none is revoked again.
        assert_eq!(
            storage
                .revoke_by_user(user_id, from_unix_secs(REVOKED_AT))
                .await
                .unwrap(),
            0
        );
        assert!(
            storage
                .fetch_by_token_digest("someone-elses")
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn persists_whether_a_session_is_an_admin_one() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let regular = session("regular", user_id);
        let admin = admin_session("admin", user_id);
        storage.insert(&regular).await.unwrap();
        storage.insert(&admin).await.unwrap();

        let fetched = storage.fetch_by_token_digest("admin").await.unwrap();
        assert_eq!(fetched, Some(admin.clone()));
        let listed = storage.list_by_user_account(user_id).await.unwrap();
        assert_eq!(listed.iter().filter(|s| s.admin).count(), 1);
        let listed = storage.list_by_user(user_id).await.unwrap();
        assert_eq!(listed.iter().filter(|s| s.admin).count(), 1);
    }

    #[tokio::test]
    async fn revokes_only_a_users_admin_sessions() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        storage.insert(&session("regular", user_id)).await.unwrap();
        storage
            .insert(&admin_session("admin-1", user_id))
            .await
            .unwrap();
        storage
            .insert(&admin_session("admin-2", user_id))
            .await
            .unwrap();
        storage
            .insert(&admin_session("someone-elses", other_user_id))
            .await
            .unwrap();

        let revoked = storage
            .revoke_admin_by_user(user_id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        assert_eq!(revoked, 2);
        let left = storage.list_by_user(user_id).await.unwrap();
        assert_eq!(left.len(), 1);
        assert!(!left[0].admin);
        assert_eq!(storage.list_by_user(other_user_id).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn purging_a_users_sessions_deletes_their_rows_revoked_ones_included() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_user_id).await;
        let revoked = session("revoked", user_id);
        storage.insert(&revoked).await.unwrap();
        storage
            .revoke_by_id(revoked.id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();
        storage.insert(&session("open", user_id)).await.unwrap();
        storage
            .insert(&session("someone-elses", other_user_id))
            .await
            .unwrap();

        let purged = storage.purge_by_user(user_id).await.unwrap();

        assert_eq!(purged, 2);
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(rows, 0);
        assert_eq!(storage.count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn lists_an_accounts_sessions_oldest_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_id).await;
        let first = session("first", user_id);
        let second = admin_session("second", user_id);
        let revoked = session("revoked", user_id);
        for session in [&first, &second, &revoked, &session("other", other_id)] {
            storage.insert(session).await.unwrap();
        }
        storage
            .revoke_by_id(revoked.id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();

        // `insert_fixture_user` gives the user an account sharing its id.
        let listed = storage.list_by_account(user_id).await.unwrap();

        let ids: Vec<_> = listed.iter().map(|session| session.id).collect();
        assert_eq!(ids, vec![first.id, second.id]);
    }

    #[tokio::test]
    async fn lists_every_session_newest_first_filtered_by_device_name() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut old = session("old", user_id);
        old.name = "Pixel_8".to_string();
        let mut new = session("new", user_id);
        new.name = "MacBook".to_string();
        new.created_at = from_unix_secs(1_700_000_100);
        let mut newest = session("newest", user_id);
        newest.name = "my pixel_8 pro".to_string();
        newest.created_at = from_unix_secs(1_700_000_200);
        let mut revoked = session("revoked", user_id);
        revoked.name = "Pixel_8 (signed out)".to_string();
        for session in [&old, &new, &newest, &revoked] {
            storage.insert(session).await.unwrap();
        }
        storage
            .revoke_by_id(revoked.id, from_unix_secs(REVOKED_AT))
            .await
            .unwrap();
        let ids = |sessions: Vec<Session>| sessions.iter().map(|s| s.id).collect::<Vec<_>>();

        let (page, total) = storage
            .list(&ListAllSessions {
                offset: 1,
                limit: 1,
                device_name_contains: None,
            })
            .await
            .unwrap();
        let (pixels, pixel_total) = storage
            .list(&ListAllSessions {
                offset: 0,
                limit: 10,
                device_name_contains: Some("PIXEL_8".to_string()),
            })
            .await
            .unwrap();

        assert_eq!((ids(page), total), (vec![new.id], 3));
        assert_eq!((ids(pixels), pixel_total), (vec![newest.id, old.id], 2));
    }
}
