use std::time::{SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
#[cfg(test)]
use mockall::automock;
use sqlx::{PgPool, Postgres, QueryBuilder, Row};
use uuid::Uuid;

use crate::tools::transactor::{self, Connection};

use super::{
    ListScripts, Result, Script, ScriptMetadata, ScriptSettings, ScriptsCursor, ScriptsError,
};

fn storage_err(err: impl std::fmt::Display) -> ScriptsError {
    ScriptsError::Storage(err.to_string())
}

/// Serializes a [`ScriptSettings`] to the JSON representation stored in
/// the `settings` column — see [`ScriptSettings`]'s doc comment for why
/// it's stored whole rather than normalized into its own table.
fn to_settings_json(settings: &ScriptSettings) -> Result<String> {
    serde_json::to_string(settings).map_err(storage_err)
}

/// Deserializes a `settings` column value back into a [`ScriptSettings`].
fn from_settings_json(json: &str) -> Result<ScriptSettings> {
    serde_json::from_str(json).map_err(storage_err)
}

/// Converts a [`SystemTime`] to the Unix-seconds representation stored in
/// the `last_updated` column.
fn to_unix_secs(time: SystemTime) -> Result<i64> {
    Ok(time
        .duration_since(UNIX_EPOCH)
        .map_err(storage_err)?
        .as_secs() as i64)
}

/// Converts a `last_updated` column value back into a [`SystemTime`].
fn from_unix_secs(secs: i64) -> SystemTime {
    UNIX_EPOCH + std::time::Duration::from_secs(secs as u64)
}

/// Low-level persistence operations for scripts, independent of any
/// business logic (id/version generation, ...).
#[cfg_attr(test, automock)]
#[async_trait]
pub trait ScriptsStorage: Send + Sync {
    /// Persists a fully-formed script.
    async fn insert(&self, script: &Script) -> Result<()>;

    /// Fetches the script matching `id`, or `None` if it doesn't exist.
    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>>;

    /// Records that `user_id` has enabled `script_id` as of `enabled_at`.
    /// Idempotent: enabling an already-enabled script leaves the existing
    /// row untouched.
    async fn enable(&self, user_id: Uuid, script_id: Uuid, enabled_at: SystemTime) -> Result<()>;

    /// Whether `user_id` currently has `script_id` enabled.
    async fn is_enabled(&self, user_id: Uuid, script_id: Uuid) -> Result<bool>;

    /// Counts the scripts currently enabled across every user belonging to
    /// `account_id`.
    async fn count_enabled_for_account(&self, account_id: Uuid) -> Result<u64>;

    /// Counts the users who currently have `script_id` enabled.
    async fn count_enabled_by(&self, script_id: Uuid) -> Result<u64>;

    /// Removes the record of `user_id` having enabled `script_id`, if any.
    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()>;

    /// Persists a fully-formed script over the row matching its id.
    async fn update(&self, script: &Script) -> Result<()>;

    /// Lists the metadata of up to `limit` of the scripts currently enabled
    /// for `user_id`, most recently enabled first, starting right after
    /// `after` (from the first one if `None`). Each comes with the cursor
    /// resuming right after it.
    async fn list_enabled(
        &self,
        user_id: Uuid,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<(ScriptMetadata, ScriptsCursor)>>;

    /// Lists the metadata of up to `limit` of the scripts marked public,
    /// most recently updated first, starting right after `after` (from the
    /// first one if `None`). Each comes with the cursor resuming right
    /// after it.
    async fn list_public(
        &self,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<(ScriptMetadata, ScriptsCursor)>>;

    /// Lists up to `input.limit` of the scripts matching `input`'s filters,
    /// public or not, after skipping `input.offset`, most recently updated
    /// first. Returns them alongside how many match in total.
    async fn list_all(&self, input: &ListScripts) -> Result<(Vec<Script>, u64)>;

    /// Sets whether `script_id` is public, leaving every other column
    /// untouched. Returns whether a script was actually updated.
    async fn set_public(&self, script_id: Uuid, is_public: bool) -> Result<bool>;

    /// Deletes `script_id`, after disabling it for every user that had it
    /// enabled, returning whether a script was actually deleted. Issues
    /// several statements: run it inside a unit of work for them to be
    /// atomic.
    async fn delete(&self, script_id: Uuid) -> Result<bool>;

    /// Disables every script `user_id` has enabled, then deletes every
    /// script `user_id` owns (after disabling it for every user that had it
    /// enabled), returning how many scripts were deleted. Issues several
    /// statements: run it inside a unit of work for them to be atomic.
    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64>;

    /// Counts every script, and how many of them are public.
    async fn stats(&self) -> Result<(u64, u64)>;
}

/// A [`ScriptsStorage`] backed by a Postgres database.
pub struct PostgresScriptsStorage {
    pool: PgPool,
}

impl PostgresScriptsStorage {
    /// `pool` is expected to already have the `scripts` table migrated onto
    /// it (see [`crate::tools::postgres::connect`]), and to be shared with the
    /// other storages persisting to the same Postgres database.
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// The connection every query in this storage runs on — see
    /// [`transactor::acquire`] for why it isn't `self.pool` directly.
    async fn connection(&self) -> Result<Connection> {
        transactor::acquire(&self.pool).await.map_err(|err| {
            ScriptsError::Storage(format!("failed to acquire a database connection: {err}"))
        })
    }
}

#[async_trait]
impl ScriptsStorage for PostgresScriptsStorage {
    async fn insert(&self, script: &Script) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO scripts (id, user_id, name, description, short_description, is_public, icon_id, version, script, settings, checksum, last_updated, type, uses_browser) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
        )
        .bind(script.id)
        .bind(script.user_id)
        .bind(&script.name)
        .bind(&script.description)
        .bind(&script.short_description)
        .bind(script.is_public)
        .bind(script.icon_id)
        .bind(script.version as i64)
        .bind(&script.script)
        .bind(to_settings_json(&script.settings)?)
        .bind(&script.checksum)
        .bind(to_unix_secs(script.last_updated)?)
        .bind(&script.r#type)
        .bind(script.uses_browser)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn fetch_by_id(&self, id: Uuid) -> Result<Option<Script>> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT id, user_id, name, description, short_description, is_public, icon_id, version, script, settings, checksum, last_updated, type, uses_browser FROM scripts WHERE id = $1",
        )
        .bind(id)
        .fetch_optional(&mut *conn)
        .await
        .map_err(storage_err)?;

        let Some(row) = row else {
            return Ok(None);
        };

        Ok(Some(row_to_script(row)?))
    }

    async fn enable(&self, user_id: Uuid, script_id: Uuid, enabled_at: SystemTime) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "INSERT INTO user_scripts (user_id, script_id, enabled_at) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(user_id)
        .bind(script_id)
        .bind(to_unix_secs(enabled_at)?)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn is_enabled(&self, user_id: Uuid, script_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        let row = sqlx::query("SELECT 1 FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .fetch_optional(&mut *conn)
            .await
            .map_err(storage_err)?;

        Ok(row.is_some())
    }

    async fn count_enabled_for_account(&self, account_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM user_scripts \
             INNER JOIN users ON users.id = user_scripts.user_id \
             WHERE users.account_id = $1",
        )
        .bind(account_id)
        .fetch_one(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(count as u64)
    }

    async fn count_enabled_by(&self, script_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        let count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_scripts WHERE script_id = $1")
                .bind(script_id)
                .fetch_one(&mut *conn)
                .await
                .map_err(|err| {
                    ScriptsError::Storage(format!(
                        "failed to count the users who enabled script {script_id}: {err}"
                    ))
                })?;

        Ok(count as u64)
    }

    async fn disable(&self, user_id: Uuid, script_id: Uuid) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query("DELETE FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .execute(&mut *conn)
            .await
            .map_err(storage_err)?;

        Ok(())
    }

    async fn list_enabled(
        &self,
        user_id: Uuid,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<(ScriptMetadata, ScriptsCursor)>> {
        let mut conn = self.connection().await?;
        let (after_secs, after_id) = cursor_binds(after)?;
        // `scripts.id` breaks ties between scripts enabled within the same
        // second, so pages never overlap.
        let rows = sqlx::query(
            "SELECT scripts.id, scripts.name, scripts.description, scripts.short_description, scripts.is_public, scripts.icon_id, scripts.version, scripts.settings, scripts.last_updated, scripts.type, scripts.uses_browser, user_scripts.enabled_at AS sorted_at \
             FROM scripts \
             INNER JOIN user_scripts ON user_scripts.script_id = scripts.id \
             WHERE user_scripts.user_id = $1 \
             AND ($2::BIGINT IS NULL OR (user_scripts.enabled_at, scripts.id) < ($2::BIGINT, $3::UUID)) \
             ORDER BY user_scripts.enabled_at DESC, scripts.id DESC \
             LIMIT $4",
        )
        .bind(user_id)
        .bind(after_secs)
        .bind(after_id)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| {
            ScriptsError::Storage(format!(
                "failed to list the scripts enabled for user {user_id}: {err}"
            ))
        })?;

        rows.into_iter().map(row_to_listed_metadata).collect()
    }

    async fn update(&self, script: &Script) -> Result<()> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "UPDATE scripts SET name = $1, description = $2, short_description = $3, is_public = $4, icon_id = $5, version = $6, script = $7, settings = $8, checksum = $9, last_updated = $10, type = $11, uses_browser = $12 WHERE id = $13",
        )
        .bind(&script.name)
        .bind(&script.description)
        .bind(&script.short_description)
        .bind(script.is_public)
        .bind(script.icon_id)
        .bind(script.version as i64)
        .bind(&script.script)
        .bind(to_settings_json(&script.settings)?)
        .bind(&script.checksum)
        .bind(to_unix_secs(script.last_updated)?)
        .bind(&script.r#type)
        .bind(script.uses_browser)
        .bind(script.id)
        .execute(&mut *conn)
        .await
        .map_err(storage_err)?;

        Ok(())
    }

    async fn list_public(
        &self,
        after: Option<ScriptsCursor>,
        limit: u32,
    ) -> Result<Vec<(ScriptMetadata, ScriptsCursor)>> {
        let mut conn = self.connection().await?;
        let (after_secs, after_id) = cursor_binds(after)?;
        // `id` breaks ties between scripts updated within the same second,
        // so pages never overlap.
        let rows = sqlx::query(
            "SELECT id, name, description, short_description, is_public, icon_id, version, settings, last_updated, type, uses_browser, last_updated AS sorted_at \
             FROM scripts \
             WHERE is_public = TRUE \
             AND ($1::BIGINT IS NULL OR (last_updated, id) < ($1::BIGINT, $2::UUID)) \
             ORDER BY last_updated DESC, id DESC \
             LIMIT $3",
        )
        .bind(after_secs)
        .bind(after_id)
        .bind(i64::from(limit))
        .fetch_all(&mut *conn)
        .await
        .map_err(|err| ScriptsError::Storage(format!("failed to list public scripts: {err}")))?;

        rows.into_iter().map(row_to_listed_metadata).collect()
    }

    async fn list_all(&self, input: &ListScripts) -> Result<(Vec<Script>, u64)> {
        let offset = i64::try_from(input.offset).map_err(|err| {
            ScriptsError::Storage(format!("invalid offset {}: {err}", input.offset))
        })?;
        let mut conn = self.connection().await?;

        let mut count = QueryBuilder::new("SELECT COUNT(*) FROM scripts");
        push_script_filters(&mut count, input);
        let total: i64 = count
            .build_query_scalar()
            .fetch_one(&mut *conn)
            .await
            .map_err(|err| ScriptsError::Storage(format!("failed to count scripts: {err}")))?;

        // `id` breaks ties between scripts updated within the same second,
        // so pages never overlap.
        let mut list = QueryBuilder::new(
            "SELECT id, user_id, name, description, short_description, is_public, icon_id, version, script, settings, checksum, last_updated, type, uses_browser \
             FROM scripts",
        );
        push_script_filters(&mut list, input);
        list.push(" ORDER BY last_updated DESC, id DESC OFFSET ")
            .push_bind(offset)
            .push(" LIMIT ")
            .push_bind(i64::from(input.limit));
        let rows = list
            .build()
            .fetch_all(&mut *conn)
            .await
            .map_err(|err| ScriptsError::Storage(format!("failed to list scripts: {err}")))?;

        let scripts = rows.into_iter().map(row_to_script).collect::<Result<_>>()?;
        Ok((scripts, total as u64))
    }

    async fn set_public(&self, script_id: Uuid, is_public: bool) -> Result<bool> {
        let mut conn = self.connection().await?;
        let result = sqlx::query("UPDATE scripts SET is_public = $1 WHERE id = $2")
            .bind(is_public)
            .bind(script_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to set the visibility of script {script_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected() > 0)
    }

    async fn delete(&self, script_id: Uuid) -> Result<bool> {
        let mut conn = self.connection().await?;
        sqlx::query("DELETE FROM user_scripts WHERE script_id = $1")
            .bind(script_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!("failed to disable script {script_id}: {err}"))
            })?;

        let result = sqlx::query("DELETE FROM scripts WHERE id = $1")
            .bind(script_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!("failed to delete script {script_id}: {err}"))
            })?;

        Ok(result.rows_affected() > 0)
    }

    async fn delete_all_for_user(&self, user_id: Uuid) -> Result<u64> {
        let mut conn = self.connection().await?;
        sqlx::query(
            "DELETE FROM user_scripts \
             WHERE user_id = $1 OR script_id IN (SELECT id FROM scripts WHERE user_id = $1)",
        )
        .bind(user_id)
        .execute(&mut *conn)
        .await
        .map_err(|err| {
            ScriptsError::Storage(format!(
                "failed to disable the scripts of user {user_id}: {err}"
            ))
        })?;

        let result = sqlx::query("DELETE FROM scripts WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *conn)
            .await
            .map_err(|err| {
                ScriptsError::Storage(format!(
                    "failed to delete the scripts of user {user_id}: {err}"
                ))
            })?;

        Ok(result.rows_affected())
    }

    async fn stats(&self) -> Result<(u64, u64)> {
        let mut conn = self.connection().await?;
        let row = sqlx::query(
            "SELECT COUNT(*) AS count, COUNT(*) FILTER (WHERE is_public) AS public_count FROM scripts",
        )
        .fetch_one(&mut *conn)
        .await
        .map_err(|err| ScriptsError::Storage(format!("failed to count scripts: {err}")))?;

        let count: i64 = row.try_get("count").map_err(storage_err)?;
        let public_count: i64 = row.try_get("public_count").map_err(storage_err)?;
        Ok((count as u64, public_count as u64))
    }
}

/// Appends `input`'s filters to `query` (over `scripts`), as a `WHERE`
/// clause.
fn push_script_filters(query: &mut QueryBuilder<Postgres>, input: &ListScripts) {
    query.push(" WHERE TRUE");
    if let Some(owner_user_id) = input.owner_user_id {
        query.push(" AND user_id = ").push_bind(owner_user_id);
    }
    if let Some(script_type) = &input.script_type {
        query.push(" AND type = ").push_bind(script_type.clone());
    }
    if let Some(is_public) = input.is_public {
        query.push(" AND is_public = ").push_bind(is_public);
    }
    if let Some(name_contains) = &input.name_contains {
        // `strpos` rather than `LIKE`, so `_` and `%` match themselves.
        query
            .push(" AND strpos(lower(name), lower(")
            .push_bind(name_contains.clone())
            .push(")) > 0");
    }
}

fn row_to_script(row: sqlx::postgres::PgRow) -> Result<Script> {
    let version: i64 = row.try_get("version").map_err(storage_err)?;
    let settings: String = row.try_get("settings").map_err(storage_err)?;
    Ok(Script {
        id: row.try_get("id").map_err(storage_err)?,
        user_id: row.try_get("user_id").map_err(storage_err)?,
        name: row.try_get("name").map_err(storage_err)?,
        description: row.try_get("description").map_err(storage_err)?,
        short_description: row.try_get("short_description").map_err(storage_err)?,
        is_public: row.try_get("is_public").map_err(storage_err)?,
        icon_id: row.try_get("icon_id").map_err(storage_err)?,
        version: version as u64,
        script: row.try_get("script").map_err(storage_err)?,
        settings: from_settings_json(&settings)?,
        checksum: row.try_get("checksum").map_err(storage_err)?,
        last_updated: from_unix_secs(row.try_get("last_updated").map_err(storage_err)?),
        r#type: row.try_get("type").map_err(storage_err)?,
        uses_browser: row.try_get("uses_browser").map_err(storage_err)?,
    })
}

/// Splits an optional [`ScriptsCursor`] into the two nullable binds a
/// paginated listing's `WHERE` clause compares against.
fn cursor_binds(cursor: Option<ScriptsCursor>) -> Result<(Option<i64>, Option<Uuid>)> {
    Ok(match cursor {
        Some(cursor) => (Some(to_unix_secs(cursor.sorted_at)?), Some(cursor.id)),
        None => (None, None),
    })
}

/// Maps a paginated listing's row — every [`ScriptMetadata`] column plus
/// `sorted_at`, the column it's sorted by — to the metadata and the cursor
/// resuming right after it.
fn row_to_listed_metadata(row: sqlx::postgres::PgRow) -> Result<(ScriptMetadata, ScriptsCursor)> {
    let version: i64 = row.try_get("version").map_err(storage_err)?;
    let settings: String = row.try_get("settings").map_err(storage_err)?;
    let metadata = ScriptMetadata {
        id: row.try_get("id").map_err(storage_err)?,
        name: row.try_get("name").map_err(storage_err)?,
        description: row.try_get("description").map_err(storage_err)?,
        short_description: row.try_get("short_description").map_err(storage_err)?,
        is_public: row.try_get("is_public").map_err(storage_err)?,
        icon_id: row.try_get("icon_id").map_err(storage_err)?,
        version: version as u64,
        settings: from_settings_json(&settings)?,
        last_updated: from_unix_secs(row.try_get("last_updated").map_err(storage_err)?),
        r#type: row.try_get("type").map_err(storage_err)?,
        uses_browser: row.try_get("uses_browser").map_err(storage_err)?,
    };
    let cursor = ScriptsCursor {
        sorted_at: from_unix_secs(row.try_get("sorted_at").map_err(storage_err)?),
        id: metadata.id,
    };
    Ok((metadata, cursor))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::scripts::models::{
        ScriptParameter, ScriptParameterChoice, ScriptParameterType,
    };
    use crate::tools::postgres::TestDatabase;

    async fn storage() -> (PostgresScriptsStorage, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let storage = PostgresScriptsStorage::new(pool.clone());
        (storage, pool)
    }

    /// Inserts a fixture user row so scripts referencing `id` satisfy the
    /// `scripts.user_id` foreign key.
    async fn insert_user(pool: &PgPool, id: Uuid) {
        crate::testing::insert_fixture_user(pool, id).await;
    }

    fn listing(offset: u64, limit: u32) -> ListScripts {
        ListScripts {
            offset,
            limit,
            owner_user_id: None,
            script_type: None,
            is_public: None,
            name_contains: None,
        }
    }

    fn script(id: Uuid, user_id: Uuid) -> Script {
        Script {
            id,
            user_id,
            name: "My Script".to_string(),
            description: "A script that does things".to_string(),
            short_description: "Does things".to_string(),
            is_public: false,
            icon_id: None,
            version: 1,
            script: "echo hello".to_string(),
            settings: ScriptSettings::default(),
            checksum: "checksum-1".to_string(),
            last_updated: from_unix_secs(1_700_000_000),
            r#type: "parser".to_string(),
            uses_browser: false,
        }
    }

    /// Inserts a fixture icon row so scripts referencing the returned id
    /// satisfy the `scripts.icon_id` foreign key.
    async fn insert_icon(pool: &PgPool) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO icons (id, content, checksum, created_at) VALUES ($1, $2, $3, 1700000000)",
        )
        .bind(id)
        .bind(vec![1u8, 2, 3])
        .bind(id.to_string())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    /// Inserts a fixture script row so `user_scripts` rows referencing `id`
    /// satisfy the `user_scripts.script_id` foreign key.
    async fn insert_script(pool: &PgPool, id: Uuid, user_id: Uuid) {
        sqlx::query(
            "INSERT INTO scripts (id, user_id, version, script, last_updated) VALUES ($1, $2, 1, 'echo hello', 1700000000)",
        )
        .bind(id)
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
    }

    /// The metadata a listing returns for `script`.
    fn metadata(script: &Script) -> ScriptMetadata {
        ScriptMetadata {
            id: script.id,
            name: script.name.clone(),
            description: script.description.clone(),
            short_description: script.short_description.clone(),
            is_public: script.is_public,
            icon_id: script.icon_id,
            version: script.version,
            settings: script.settings.clone(),
            last_updated: script.last_updated,
            r#type: script.r#type.clone(),
            uses_browser: script.uses_browser,
        }
    }

    /// Just the metadata of a listing's results, dropping their cursors.
    fn metadatas(listed: Vec<(ScriptMetadata, ScriptsCursor)>) -> Vec<ScriptMetadata> {
        listed.into_iter().map(|(metadata, _)| metadata).collect()
    }

    async fn is_enabled(pool: &PgPool, user_id: Uuid, script_id: Uuid) -> bool {
        sqlx::query("SELECT 1 FROM user_scripts WHERE user_id = $1 AND script_id = $2")
            .bind(user_id)
            .bind(script_id)
            .fetch_optional(pool)
            .await
            .unwrap()
            .is_some()
    }

    #[tokio::test]
    async fn inserts_and_fetches_a_script_by_id() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script = script(Uuid::now_v7(), user_id);

        storage.insert(&script).await.unwrap();

        let fetched = storage.fetch_by_id(script.id).await.unwrap();

        assert_eq!(fetched, Some(script));
    }

    #[tokio::test]
    async fn inserts_fetches_and_lists_a_public_script_with_an_icon() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut script = script(Uuid::now_v7(), user_id);
        script.is_public = true;
        script.icon_id = Some(insert_icon(&pool).await);

        storage.insert(&script).await.unwrap();

        let fetched = storage.fetch_by_id(script.id).await.unwrap();
        let listed = metadatas(storage.list_public(None, 10).await.unwrap());

        assert_eq!(fetched, Some(script.clone()));
        assert_eq!(listed, vec![metadata(&script)]);
    }

    #[tokio::test]
    async fn rejects_a_script_pointing_at_an_unknown_icon() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut script = script(Uuid::now_v7(), user_id);
        script.icon_id = Some(Uuid::now_v7());

        assert!(matches!(
            storage.insert(&script).await,
            Err(ScriptsError::Storage(_))
        ));
    }

    #[tokio::test]
    async fn fetches_and_lists_whether_a_script_uses_the_browser() {
        let (storage, pool) = storage().await;
        let author_id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        insert_user(&pool, author_id).await;
        insert_user(&pool, user_id).await;
        let mut script = script(Uuid::now_v7(), author_id);
        script.is_public = true;
        script.uses_browser = true;
        storage.insert(&script).await.unwrap();
        storage
            .enable(user_id, script.id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        let fetched = storage.fetch_by_id(script.id).await.unwrap().unwrap();
        let enabled = metadatas(storage.list_enabled(user_id, None, 10).await.unwrap());
        let public = metadatas(storage.list_public(None, 10).await.unwrap());
        let (all, _) = storage.list_all(&listing(0, 10)).await.unwrap();

        assert!(fetched.uses_browser);
        assert_eq!(enabled, vec![metadata(&script)]);
        assert_eq!(public, vec![metadata(&script)]);
        assert_eq!(all, vec![script]);
    }

    #[tokio::test]
    async fn a_script_stored_without_uses_browser_reads_as_not_using_it() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        insert_script(&pool, script_id, user_id).await;

        let fetched = storage.fetch_by_id(script_id).await.unwrap().unwrap();

        assert!(!fetched.uses_browser);
    }

    #[tokio::test]
    async fn fetching_an_unknown_id_returns_none() {
        let (storage, _pool) = storage().await;

        let fetched = storage.fetch_by_id(Uuid::now_v7()).await.unwrap();

        assert_eq!(fetched, None);
    }

    #[tokio::test]
    async fn enables_a_script_for_a_user() {
        let (storage, pool) = storage().await;
        let author_id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        insert_user(&pool, author_id).await;
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        insert_script(&pool, script_id, author_id).await;

        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert!(is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn enabling_an_already_enabled_script_is_a_no_op() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        insert_script(&pool, script_id, user_id).await;
        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        storage
            .enable(user_id, script_id, from_unix_secs(1_800_000_000))
            .await
            .unwrap();

        assert!(is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn is_enabled_reflects_whether_a_script_is_enabled() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let script_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_script(&pool, script_id, user_id).await;

        assert!(!storage.is_enabled(user_id, script_id).await.unwrap());

        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert!(storage.is_enabled(user_id, script_id).await.unwrap());
    }

    #[tokio::test]
    async fn counts_the_scripts_enabled_across_an_accounts_users() {
        let (storage, pool) = storage().await;
        // `insert_fixture_user` gives each user its own account, sharing its
        // id; a second user is attached to the first one's account by hand.
        let account_id = Uuid::now_v7();
        let other_account_user_id = Uuid::now_v7();
        insert_user(&pool, account_id).await;
        insert_user(&pool, other_account_user_id).await;
        let second_user_id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id) VALUES ($1, $2, '\\x01', 1700000000, $3)",
        )
        .bind(second_user_id)
        .bind(format!("user-{second_user_id}"))
        .bind(account_id)
        .execute(&*pool)
        .await
        .unwrap();

        for user_id in [account_id, second_user_id, other_account_user_id] {
            let script_id = Uuid::now_v7();
            insert_script(&pool, script_id, user_id).await;
            storage
                .enable(user_id, script_id, from_unix_secs(1_700_000_000))
                .await
                .unwrap();
        }

        assert_eq!(
            storage.count_enabled_for_account(account_id).await.unwrap(),
            2
        );
        assert_eq!(
            storage
                .count_enabled_for_account(other_account_user_id)
                .await
                .unwrap(),
            1
        );
        assert_eq!(
            storage
                .count_enabled_for_account(Uuid::now_v7())
                .await
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn disables_an_enabled_script() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        insert_script(&pool, script_id, user_id).await;
        storage
            .enable(user_id, script_id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        storage.disable(user_id, script_id).await.unwrap();

        assert!(!is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn disabling_a_script_that_isnt_enabled_is_a_no_op() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script_id = Uuid::now_v7();
        insert_script(&pool, script_id, user_id).await;

        storage.disable(user_id, script_id).await.unwrap();

        assert!(!is_enabled(&pool, user_id, script_id).await);
    }

    #[tokio::test]
    async fn lists_the_scripts_enabled_for_a_user() {
        let (storage, pool) = storage().await;
        let author_id = Uuid::now_v7();
        let user_id = Uuid::now_v7();
        insert_user(&pool, author_id).await;
        insert_user(&pool, user_id).await;
        let enabled_script = script(Uuid::now_v7(), author_id);
        let other_script = script(Uuid::now_v7(), author_id);
        storage.insert(&enabled_script).await.unwrap();
        storage.insert(&other_script).await.unwrap();
        storage
            .enable(user_id, enabled_script.id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        let listed = storage.list_enabled(user_id, None, 10).await.unwrap();

        assert_eq!(
            listed,
            vec![(
                metadata(&enabled_script),
                ScriptsCursor {
                    sorted_at: from_unix_secs(1_700_000_000),
                    id: enabled_script.id,
                }
            )]
        );
    }

    #[tokio::test]
    async fn pages_through_the_scripts_enabled_for_a_user_most_recently_enabled_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let first = script(Uuid::now_v7(), user_id);
        let second = script(Uuid::now_v7(), user_id);
        let third = script(Uuid::now_v7(), user_id);
        for (script, enabled_at) in [
            (&first, 1_700_000_000),
            (&second, 1_700_000_100),
            (&third, 1_700_000_100),
        ] {
            storage.insert(script).await.unwrap();
            storage
                .enable(user_id, script.id, from_unix_secs(enabled_at))
                .await
                .unwrap();
        }

        let page = storage.list_enabled(user_id, None, 2).await.unwrap();
        let after = page.last().unwrap().1;
        let next_page = storage.list_enabled(user_id, Some(after), 2).await.unwrap();

        // `second` and `third` were enabled within the same second: the
        // larger (later UUIDv7) id comes first.
        assert_eq!(metadatas(page), vec![metadata(&third), metadata(&second)]);
        assert_eq!(metadatas(next_page), vec![metadata(&first)]);
    }

    #[tokio::test]
    async fn updates_a_script() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script = script(Uuid::now_v7(), user_id);
        storage.insert(&script).await.unwrap();

        let mut updated = script.clone();
        updated.name = "New Name".to_string();
        updated.description = "New description".to_string();
        updated.short_description = "New short description".to_string();
        updated.is_public = true;
        updated.icon_id = Some(insert_icon(&pool).await);
        updated.version = 2;
        updated.script = "echo updated".to_string();
        updated.settings = ScriptSettings {
            parameters: std::collections::HashMap::from([(
                "api_key".to_string(),
                ScriptParameter {
                    label: "API key".to_string(),
                    placeholder: "abc123".to_string(),
                    parameter_type: ScriptParameterType::String,
                    required: true,
                    secret: true,
                    choices: vec![ScriptParameterChoice {
                        value: "eu".to_string(),
                        label: "Europe".to_string(),
                    }],
                },
            )]),
            allowed_domains: vec!["example.com".to_string()],
        };
        updated.checksum = "checksum-2".to_string();
        updated.last_updated = from_unix_secs(1_800_000_000);
        updated.uses_browser = true;
        storage.update(&updated).await.unwrap();

        let fetched = storage.fetch_by_id(script.id).await.unwrap();

        assert_eq!(fetched, Some(updated));
    }

    #[tokio::test]
    async fn listing_enabled_scripts_for_a_user_with_none_returns_empty() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;

        let listed = storage.list_enabled(user_id, None, 10).await.unwrap();

        assert_eq!(listed, vec![]);
    }

    #[tokio::test]
    async fn lists_only_the_public_scripts() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut public_script = script(Uuid::now_v7(), user_id);
        public_script.is_public = true;
        let private_script = script(Uuid::now_v7(), user_id);
        storage.insert(&public_script).await.unwrap();
        storage.insert(&private_script).await.unwrap();

        let listed = storage.list_public(None, 10).await.unwrap();

        assert_eq!(metadatas(listed), vec![metadata(&public_script)]);
    }

    #[tokio::test]
    async fn pages_through_the_public_scripts_most_recently_updated_first() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let public = |last_updated| {
            let mut script = script(Uuid::now_v7(), user_id);
            script.is_public = true;
            script.last_updated = from_unix_secs(last_updated);
            script
        };
        let oldest = public(1_700_000_000);
        let newest = public(1_700_000_200);
        let middle = public(1_700_000_100);
        for script in [&oldest, &newest, &middle] {
            storage.insert(script).await.unwrap();
        }

        let page = storage.list_public(None, 2).await.unwrap();
        let after = page.last().unwrap().1;
        let next_page = storage.list_public(Some(after), 2).await.unwrap();

        assert_eq!(
            after,
            ScriptsCursor {
                sorted_at: middle.last_updated,
                id: middle.id,
            }
        );
        assert_eq!(metadatas(page), vec![metadata(&newest), metadata(&middle)]);
        assert_eq!(metadatas(next_page), vec![metadata(&oldest)]);
    }

    #[tokio::test]
    async fn listing_public_scripts_with_none_returns_empty() {
        let (storage, _pool) = storage().await;

        let listed = storage.list_public(None, 10).await.unwrap();

        assert_eq!(listed, vec![]);
    }

    #[tokio::test]
    async fn lists_every_script_most_recently_updated_first_with_the_total() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut oldest = script(Uuid::now_v7(), user_id);
        oldest.last_updated = from_unix_secs(1_700_000_000);
        let mut middle = script(Uuid::now_v7(), user_id);
        middle.last_updated = from_unix_secs(1_700_000_100);
        middle.is_public = true;
        let mut newest = script(Uuid::now_v7(), user_id);
        newest.last_updated = from_unix_secs(1_700_000_200);
        for script in [&oldest, &middle, &newest] {
            storage.insert(script).await.unwrap();
        }

        let (scripts, total) = storage.list_all(&listing(1, 5)).await.unwrap();

        assert_eq!(scripts, vec![middle, oldest]);
        assert_eq!(total, 3);
    }

    #[tokio::test]
    async fn lists_scripts_by_owner_type_visibility_and_name() {
        let (storage, pool) = storage().await;
        let owner = Uuid::now_v7();
        let other = Uuid::now_v7();
        insert_user(&pool, owner).await;
        insert_user(&pool, other).await;
        let mut matching = script(Uuid::now_v7(), owner);
        matching.name = "Ameli_Scraper".to_string();
        matching.r#type = "scraper".to_string();
        matching.is_public = true;
        let mut private = matching.clone();
        private.id = Uuid::now_v7();
        private.is_public = false;
        let mut parser = matching.clone();
        parser.id = Uuid::now_v7();
        parser.r#type = "parser".to_string();
        let mut others = matching.clone();
        others.id = Uuid::now_v7();
        others.user_id = other;
        let mut renamed = matching.clone();
        renamed.id = Uuid::now_v7();
        renamed.name = "Impots".to_string();
        for script in [&matching, &private, &parser, &others, &renamed] {
            storage.insert(script).await.unwrap();
        }

        let (scripts, total) = storage
            .list_all(&ListScripts {
                owner_user_id: Some(owner),
                script_type: Some("scraper".to_string()),
                is_public: Some(true),
                name_contains: Some("i_s".to_string()),
                ..listing(0, 10)
            })
            .await
            .unwrap();

        assert_eq!(scripts, vec![matching]);
        assert_eq!(total, 1);
    }

    #[tokio::test]
    async fn counts_the_users_who_enabled_a_script() {
        let (storage, pool) = storage().await;
        let author = Uuid::now_v7();
        insert_user(&pool, author).await;
        let script = script(Uuid::now_v7(), author);
        storage.insert(&script).await.unwrap();
        for _ in 0..2 {
            let user_id = Uuid::now_v7();
            insert_user(&pool, user_id).await;
            storage
                .enable(user_id, script.id, from_unix_secs(1_700_000_000))
                .await
                .unwrap();
        }

        assert_eq!(storage.count_enabled_by(script.id).await.unwrap(), 2);
        assert_eq!(storage.count_enabled_by(Uuid::now_v7()).await.unwrap(), 0);
    }

    #[tokio::test]
    async fn sets_whether_a_script_is_public() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let script = script(Uuid::now_v7(), user_id);
        storage.insert(&script).await.unwrap();

        assert!(storage.set_public(script.id, true).await.unwrap());

        let fetched = storage.fetch_by_id(script.id).await.unwrap().unwrap();
        assert!(fetched.is_public);
        assert_eq!(fetched.version, script.version);
        assert!(!storage.set_public(Uuid::now_v7(), true).await.unwrap());
    }

    #[tokio::test]
    async fn deletes_a_script_enabled_by_other_users() {
        let (storage, pool) = storage().await;
        let owner_id = Uuid::now_v7();
        let other_id = Uuid::now_v7();
        insert_user(&pool, owner_id).await;
        insert_user(&pool, other_id).await;
        let script = script(Uuid::now_v7(), owner_id);
        storage.insert(&script).await.unwrap();
        storage
            .enable(other_id, script.id, from_unix_secs(1_700_000_000))
            .await
            .unwrap();

        assert!(storage.delete(script.id).await.unwrap());

        assert_eq!(storage.fetch_by_id(script.id).await.unwrap(), None);
        assert!(!is_enabled(&pool, other_id, script.id).await);
        assert!(!storage.delete(script.id).await.unwrap());
    }

    #[tokio::test]
    async fn deletes_every_script_of_a_user_and_disables_what_it_enabled() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        let other_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        insert_user(&pool, other_id).await;
        let owned = script(Uuid::now_v7(), user_id);
        let others = script(Uuid::now_v7(), other_id);
        storage.insert(&owned).await.unwrap();
        storage.insert(&others).await.unwrap();
        let now = from_unix_secs(1_700_000_000);
        storage.enable(other_id, owned.id, now).await.unwrap();
        storage.enable(user_id, others.id, now).await.unwrap();
        storage.enable(other_id, others.id, now).await.unwrap();

        let deleted = storage.delete_all_for_user(user_id).await.unwrap();

        assert_eq!(deleted, 1);
        assert_eq!(storage.fetch_by_id(owned.id).await.unwrap(), None);
        assert!(storage.fetch_by_id(others.id).await.unwrap().is_some());
        assert!(!is_enabled(&pool, user_id, others.id).await);
        assert!(is_enabled(&pool, other_id, others.id).await);
    }

    #[tokio::test]
    async fn stats_count_every_script_and_the_public_ones() {
        let (storage, pool) = storage().await;
        let user_id = Uuid::now_v7();
        insert_user(&pool, user_id).await;
        let mut public = script(Uuid::now_v7(), user_id);
        public.is_public = true;
        storage.insert(&public).await.unwrap();
        storage
            .insert(&script(Uuid::now_v7(), user_id))
            .await
            .unwrap();

        assert_eq!(storage.stats().await.unwrap(), (2, 1));
    }
}
