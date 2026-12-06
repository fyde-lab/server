//! Test-only primitives for building random-but-plausible fixture data,
//! used by the `Fake*` builders in each domain's `models.rs`. Draws
//! randomness from repeated [`Uuid::new_v4`] (backed by the OS's CSPRNG)
//! rather than pulling in a dedicated `rand`-style crate just for test
//! fixtures.

use std::time::SystemTime;

use uuid::Uuid;

const WORDS: &[&str] = &[
    "quarterly",
    "invoice",
    "roadmap",
    "proposal",
    "budget",
    "summary",
    "agenda",
    "memo",
    "brief",
    "checklist",
];

const FIRST_NAMES: &[&str] = &[
    "alice", "bob", "priya", "chen", "fatima", "diego", "sofia", "noah",
];

const DEVICES: &[&str] = &[
    "MacBook Pro",
    "iPhone",
    "iPad",
    "Work Laptop",
    "Home Desktop",
    "Pixel",
];

const LANGUAGES: &[&str] = &["en", "fr", "de", "es", "pt", "ja"];

/// `len` random bytes from the OS's CSPRNG.
pub(crate) fn random_bytes(len: usize) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(len);
    while bytes.len() < len {
        bytes.extend_from_slice(Uuid::new_v4().as_bytes());
    }
    bytes.truncate(len);
    bytes
}

/// A random lowercase hex string encoding `len` random bytes.
pub(crate) fn random_hex(len: usize) -> String {
    random_bytes(len)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// A random non-negative integer in `0..max`.
pub(crate) fn random_u64(max: u64) -> u64 {
    (Uuid::new_v4().as_u128() % u128::from(max)) as u64
}

pub(crate) fn random_bool() -> bool {
    random_u64(2) == 0
}

fn pick(words: &'static [&'static str]) -> &'static str {
    words[random_u64(words.len() as u64) as usize]
}

/// A device label in the style a user would pick, e.g. `"priya's iPad"`.
pub(crate) fn random_device_name() -> String {
    format!("{}'s {}", pick(FIRST_NAMES), pick(DEVICES))
}

pub(crate) fn random_username() -> String {
    format!("{}_{}", pick(WORDS), random_hex(3))
}

pub(crate) fn random_language() -> String {
    pick(LANGUAGES).to_string()
}

/// A random point in time within the last 30 days, so fixtures never carry
/// a future `created_at`.
pub(crate) fn random_past_time() -> SystemTime {
    SystemTime::now() - std::time::Duration::from_secs(random_u64(30 * 24 * 60 * 60))
}

/// Inserts a fixture `accounts` row with `id` as both the account id and
/// its principal user id, so a user row inserted with `account_id = id`
/// satisfies the `users.account_id` foreign key.
pub(crate) async fn insert_fixture_account(pool: &sqlx::PgPool, id: Uuid) {
    sqlx::query(
        "INSERT INTO accounts (id, plan_id, created_at, principal_user_id) VALUES ($1, 'free', $2, $3)",
    )
        .bind(id)
        .bind(1_700_000_000_i64)
        .bind(id)
        .execute(pool)
        .await
        .unwrap();
}

/// Inserts a fixture `users` row (and the account it belongs to, sharing its
/// id), so rows in other tables referencing user `id` satisfy their
/// `user_id` foreign key.
pub(crate) async fn insert_fixture_user(pool: &sqlx::PgPool, id: Uuid) {
    insert_fixture_account(pool, id).await;
    sqlx::query(
        "INSERT INTO users (id, username, opaque_record, created_at, account_id) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(format!("user-{id}"))
    .bind(vec![1u8, 2, 3])
    .bind(1_700_000_000_i64)
    .bind(id)
    .execute(pool)
    .await
    .unwrap();
}

/// Inserts a fixture open `sessions` row of user `user_id` (whose row must
/// exist), so rows in other tables referencing session `id` satisfy their
/// `session_id` foreign key.
pub(crate) async fn insert_fixture_session(pool: &sqlx::PgPool, id: Uuid, user_id: Uuid) {
    sqlx::query(
        "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(id)
    .bind(user_id)
    .bind("fixture device")
    .bind(random_hex(32))
    .bind(1_700_000_000_i64)
    .execute(pool)
    .await
    .unwrap();
}
