/// A single logged, opaque write event. The server never reads
/// `encrypted_content` — only the client that wrote it and clients
/// consuming the changelog can decrypt it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangelogEntry {
    /// The entry's auto-incrementing offset in the changelog.
    pub offset: i64,
    pub encrypted_content: Vec<u8>,
}
