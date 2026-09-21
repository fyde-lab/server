//! Test-only primitives for building random-but-plausible fixture data,
//! used by the `Fake*` builders in each domain's `models.rs`. Draws
//! randomness from repeated [`Uuid::new_v4`] (backed by the OS's CSPRNG)
//! rather than pulling in a dedicated `rand`-style crate just for test
//! fixtures.

use std::time::{SystemTime, UNIX_EPOCH};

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

/// A random Unix timestamp within the last 30 days, so fixtures never
/// carry a future `created_at`.
pub(crate) fn random_past_timestamp() -> i64 {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock is before the Unix epoch")
        .as_secs() as i64;
    now - random_u64(30 * 24 * 60 * 60) as i64
}
