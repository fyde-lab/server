use std::time::SystemTime;

use unic_langid::LanguageIdentifier;
use unicode_properties::{GeneralCategoryGroup, UnicodeGeneralCategory};
use uuid::Uuid;
use validator::{Validate, ValidationError};

use crate::domains::sessions::Session;

/// Bounds shared by the `validator`-validated request structs below. These
/// are generous upper bounds on what a legitimate client ever sends, not a
/// completeness check on the OPAQUE protocol itself (malformed protocol
/// messages are rejected by `tools::opaque`'s own `deserialize` calls
/// regardless).
const MIN_USERNAME_LEN: u64 = 3;
const MAX_USERNAME_LEN: u64 = 32;
const MAX_DEVICE_NAME_LEN: u64 = 128;
const MAX_LOGIN_ID_LEN: u64 = 64;
const MAX_OPAQUE_MESSAGE_LEN: u64 = 4096;
const MAX_ENCRYPTED_MASTER_KEY_LEN: u64 = 4096;
/// Exact length of the key a client derives from its recovery key to prove
/// knowledge of it (see [`SetRecoveryKey::recovery_auth_key`]).
const RECOVERY_AUTH_KEY_LEN: u64 = 32;

/// Checks a device name is visible text made only of allowed characters:
/// letters, combining marks, digits, punctuation, symbols (emoji included)
/// and the plain space (U+0020). Everything else is refused: control
/// characters, other separators (line/paragraph separators, non-breaking or
/// other exotic spaces), format characters such as the zero-width and
/// bidirectional-formatting ones (U+200B-U+200F, U+202A-U+202E, ...),
/// private-use and unassigned code points. With those, "Pierre's iPhone"
/// could be made to read as another device in the user's session lists.
fn device_name_charset(device_name: &str) -> Result<(), ValidationError> {
    let allowed = |c: char| {
        c == ' '
            || matches!(
                c.general_category_group(),
                GeneralCategoryGroup::Letter
                    | GeneralCategoryGroup::Mark
                    | GeneralCategoryGroup::Number
                    | GeneralCategoryGroup::Punctuation
                    | GeneralCategoryGroup::Symbol
            )
    };
    if device_name.trim().is_empty() || !device_name.chars().all(allowed) {
        return Err(ValidationError::new("invalid_character").with_message(
            "must be visible text: letters, digits, punctuation, symbols and spaces only".into(),
        ));
    }
    Ok(())
}

fn username_charset(username: &str) -> Result<(), ValidationError> {
    if !username
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.')
    {
        return Err(ValidationError::new("invalid_character")
            .with_message("must only contain ASCII letters, digits, '_', '-' or '.'".into()));
    }
    Ok(())
}

/// Checks that `value` parses as a well-formed BCP 47 language tag (e.g.
/// `"en"`, `"fr-CA"`), via [`unic_langid`] rather than an ad hoc
/// length/charset check.
fn valid_language(value: &str) -> Result<(), ValidationError> {
    value.parse::<LanguageIdentifier>().map_err(|_| {
        ValidationError::new("invalid_format")
            .with_message("must be a well-formed BCP 47 language tag".into())
    })?;
    Ok(())
}

/// Input to [`super::UsersService::start_registration`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartRegistration {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::UsersService::fetch_by_username`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FetchByUsername {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
}

/// Input to [`super::UsersService::start_login`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartLogin {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::UsersService::finish_login`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FinishLogin {
    #[validate(length(min = 1, max = MAX_LOGIN_ID_LEN))]
    pub login_id: String,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
    #[validate(
        length(min = 1, max = MAX_DEVICE_NAME_LEN),
        custom(function = "device_name_charset")
    )]
    pub device_name: String,
    /// One of the user's open sessions to close in favor of the new one,
    /// when it's already at its session limit. Checked against the user's
    /// sessions by `finish_login` itself, once the caller is authenticated.
    pub replace_session_id: Option<Uuid>,
    /// Opens an admin session (see `sessions::Session::is_admin`), which
    /// doesn't count toward the user's session limit. Refused with
    /// [`super::UsersError::NotAdmin`] unless the user is an admin.
    pub admin_session: bool,
}

/// Input to [`super::UsersService::fetch_by_id`]. Not validated: `user_id`
/// comes from the caller's already-authenticated session (see
/// `tools::auth`), not a request field.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FetchUserById {
    pub user_id: Uuid,
}

/// Input to [`super::UsersService::add_to_total_size`]. Not validated:
/// `delta_bytes` is never client-supplied — it's
/// `changelog::DefaultService::record`'s own count of bytes it just wrote,
/// computed server-side from `encrypted_content.len()`, not a field lifted
/// from a request.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct AddToTotalSize {
    pub user_id: Uuid,
    pub delta_bytes: u64,
}

/// Input to [`super::UsersService::start_password_check`]. `user_id` comes
/// from the caller's already-authenticated session (see `tools::auth`), not
/// a request field, so it isn't validated here.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartPasswordCheck {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::UsersService::finish_password_check`]. `user_id` comes
/// from the caller's already-authenticated session, like
/// [`StartPasswordCheck`]'s.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FinishPasswordCheck {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_LOGIN_ID_LEN))]
    pub login_id: String,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
}

/// Input to [`super::UsersService::remove_from_total_size`]. Not validated:
/// `delta_bytes` is never client-supplied — it's
/// `changelog::DefaultService::prune`'s own sum of the sizes of the entries
/// it just deleted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoveFromTotalSize {
    pub user_id: Uuid,
    pub delta_bytes: u64,
}

/// Input to [`super::UsersService::start_change_password`]. `user_id` comes
/// from the caller's already-authenticated session (see `tools::auth`), not
/// a request field, so it isn't validated here.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartChangePassword {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::UsersService::finish_change_password`]. `user_id` and
/// `session_id` come from the caller's already-authenticated session (see
/// `tools::auth`), not request fields, so they aren't validated here.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FinishChangePassword {
    pub user_id: Uuid,
    /// The session making the change, the only one kept open.
    pub session_id: Uuid,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
    /// Required: an empty one would leave the account's data undecryptable
    /// by every device that logs in afterwards.
    #[validate(length(min = 1, max = MAX_ENCRYPTED_MASTER_KEY_LEN))]
    pub encrypted_master_key: Vec<u8>,
}

/// Input to [`super::UsersService::set_recovery_key`]. `user_id` comes from
/// the caller's already-authenticated session (see `tools::auth`), not a
/// request field, so it isn't validated here.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct SetRecoveryKey {
    pub user_id: Uuid,
    /// The key the client derived from its recovery key to present again at
    /// recovery. Only its SHA-256 digest is persisted.
    #[validate(length(equal = RECOVERY_AUTH_KEY_LEN))]
    pub recovery_auth_key: Vec<u8>,
    /// The master key, encrypted client-side under the other key derived
    /// from the recovery key. Opaque to the server.
    #[validate(length(min = 1, max = MAX_ENCRYPTED_MASTER_KEY_LEN))]
    pub recovery_encrypted_master_key: Vec<u8>,
}

/// Input to [`super::UsersService::delete_recovery_key`]. `user_id` comes
/// from the caller's already-authenticated session, so it isn't validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteRecoveryKey {
    pub user_id: Uuid,
}

/// Input to [`super::UsersService::fetch_recovery_key_status`]. `user_id`
/// comes from the caller's already-authenticated session, so it isn't
/// validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRecoveryKeyStatus {
    pub user_id: Uuid,
}

/// Input to [`super::UsersService::start_recovery`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartRecovery {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
    #[validate(length(equal = RECOVERY_AUTH_KEY_LEN))]
    pub recovery_auth_key: Vec<u8>,
    /// The client's serialized OPAQUE `RegistrationRequest`, derived from
    /// the new password.
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::UsersService::finish_recovery`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FinishRecovery {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
    #[validate(length(equal = RECOVERY_AUTH_KEY_LEN))]
    pub recovery_auth_key: Vec<u8>,
    /// The client's serialized OPAQUE `RegistrationUpload`, derived from
    /// the new password.
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
    /// The master key, re-encrypted client-side under the new password's
    /// export key.
    #[validate(length(min = 1, max = MAX_ENCRYPTED_MASTER_KEY_LEN))]
    pub encrypted_master_key: Vec<u8>,
    #[validate(
        length(min = 1, max = MAX_DEVICE_NAME_LEN),
        custom(function = "device_name_charset")
    )]
    pub device_name: String,
}

/// A user's recovery key, as the server knows it: never the key itself (a
/// BIP39 mnemonic that stays client-side), only what's needed to check a
/// client knows it and to hand it back the master key it protects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryKey {
    /// SHA-256 digest of the key the client presents at recovery.
    pub(super) verifier: Vec<u8>,
    /// The master key, encrypted client-side under the recovery key. Opaque
    /// to the server.
    pub(super) encrypted_master_key: Vec<u8>,
    pub(super) created_at: SystemTime,
}

impl RecoveryKey {
    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }
}

/// What [`super::UsersService::start_recovery`] hands back to a client that
/// proved knowledge of the account's recovery key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryStarted {
    /// The server's serialized OPAQUE `RegistrationResponse` for the new
    /// password.
    pub(super) opaque_response: Vec<u8>,
    /// The master key encrypted under the recovery key, for the client to
    /// re-encrypt under the new password.
    pub(super) recovery_encrypted_master_key: Vec<u8>,
}

/// Input to [`super::UsersService::list_sessions`]. `user_id` comes from the
/// caller's already-authenticated session (see `tools::auth`), not a request
/// field, so it isn't validated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListSessions {
    pub user_id: Uuid,
}

/// Input to [`super::UsersService::revoke_session`]. `user_id` comes from the
/// caller's already-authenticated session, like [`ListSessions`];
/// `session_id` is checked against the caller's own sessions by the service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevokeSession {
    pub user_id: Uuid,
    pub session_id: Uuid,
}

/// Input to [`super::UsersService::list`]. Not validated here: only
/// reachable through `admin::AdminService::list_users`, which validates its
/// own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListUsers {
    pub offset: u64,
    pub limit: u32,
    /// Only lists users whose username contains this, ignoring case.
    pub username_contains: Option<String>,
    /// Only lists users with this role.
    pub role: Option<Role>,
    pub sort: UserSort,
}

/// The order [`super::UsersService::list`] lists users in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UserSort {
    /// Oldest first.
    #[default]
    CreatedAsc,
    /// Newest first.
    CreatedDesc,
    /// Largest `total_size` first.
    TotalSizeDesc,
    /// By username, ignoring case.
    UsernameAsc,
}

/// A page of users returned by [`super::UsersService::list`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsersPage {
    pub users: Vec<User>,
    /// How many users match the listing in total, across every page.
    pub total: u64,
}

/// Server-wide user counters, returned by [`super::UsersService::stats`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsersStats {
    pub user_count: u64,
    pub admin_count: u64,
    /// Total size, in bytes, of everything stored by every user.
    pub total_size: u64,
}

/// Input to [`super::UsersService::set_role`]. Not validated here: only
/// reachable through `admin::AdminService::set_user_role`, which checks the
/// caller may change `user_id`'s role first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetRole {
    pub user_id: Uuid,
    pub role: Role,
}

/// Input to [`super::UsersService::set_limits`]. Not validated here: only
/// reachable through `admin::AdminService::set_user_limits`, which
/// validates its own input first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetLimits {
    pub user_id: Uuid,
    pub limits: UserLimits,
}

/// Input to [`super::UsersService::delete`]. Not validated here, for the
/// same reason as [`SetRole`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeleteUser {
    pub user_id: Uuid,
}

/// Input for [`super::UsersService::mark_deleted`]. `user_id` comes from
/// the caller's authenticated session, so it carries no rule.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct MarkUserDeleted {
    pub user_id: Uuid,
}

/// The most ids one [`super::UsersService::list_deleted`] call returns.
pub const MAX_LIST_DELETED_LIMIT: u32 = 1000;

/// Input for [`super::UsersService::list_deleted`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct ListDeletedUsers {
    /// How many ids to return at most.
    #[validate(range(min = 1, max = MAX_LIST_DELETED_LIMIT))]
    pub limit: u32,
    /// Users to leave out, e.g. those a purge pass already failed to erase.
    /// Computed server-side, so it carries no rule.
    pub excluding: Vec<Uuid>,
}

/// A user's quotas, each bounding what that user alone may have at once.
/// Only the server enforces them; the admin panel, which owns accounts and
/// plans, sets them through `admin.v1.AdminService/SetUserLimits`. A user
/// may be over one after it was lowered: what it already has is kept, and
/// only further writes are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UserLimits {
    /// Scripts the user may have enabled at once.
    pub max_scripts: u32,
    /// Sessions the user may have open at once, admin sessions (see
    /// `sessions::Session::is_admin`) aside.
    pub max_sessions: u32,
    /// Bytes the user may store ([`User::total_size`]).
    pub max_size: u64,
}

/// The quotas every newly registered user starts with (the `users` table's
/// column defaults too): no admin panel takes part in registration.
pub const DEFAULT_USER_LIMITS: UserLimits = UserLimits {
    max_scripts: 5,
    max_sessions: 1,
    max_size: 5 * 1024 * 1024,
};

/// The quotas the admin [`AdminBootstrap`] names starts with.
pub const ADMIN_USER_LIMITS: UserLimits = UserLimits {
    max_scripts: 200,
    max_sessions: 3,
    max_size: 10 * 1024 * 1024 * 1024,
};

/// Which newly registered user, if any, is made an admin (with
/// [`ADMIN_USER_LIMITS`]) by [`super::UsersService::finish_registration`].
/// Registration is open to anyone, so the server's operator has to name the
/// admin: `main` reads it from `FYDE_ADMIN_USERNAME`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdminBootstrap {
    /// No new user is made an admin; existing admins promote others
    /// through `admin.v1.AdminService/SetUserRole`.
    Nobody,
    /// The user registering this username, whenever it does.
    Username(String),
    /// The very first user ever registered. Only for
    /// `spawn_test_server`'s throwaway servers: on a real one, whoever
    /// reaches a fresh deployment first would own it.
    FirstUser,
}

/// A user's privilege level. A newly registered user is a
/// [`Role::User`] unless [`AdminBootstrap`] names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Admin,
    User,
}

impl Role {
    fn as_str(&self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::User => "user",
        }
    }
}

impl std::fmt::Display for Role {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for Role {
    type Err = String;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "admin" => Ok(Role::Admin),
            "user" => Ok(Role::User),
            other => Err(format!("unknown role: {other}")),
        }
    }
}

/// A user account managed by the users service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    pub(super) id: Uuid,
    pub(super) username: String,
    /// The account's OPAQUE registration record (a serialized `opaque-ke`
    /// `ServerRegistration`, wrapping the client's `RegistrationUpload`), persisted in place of a password
    /// hash. Opaque to the server: never inspected outside the OPAQUE
    /// protocol exchange itself, which only ever needs it as an opaque
    /// blob — see [`crate::tools::opaque`].
    pub(super) opaque_record: Vec<u8>,
    /// The user's master key, encrypted client-side. Opaque to the server:
    /// stored and returned as-is, never inspected or decrypted here.
    pub(super) encrypted_master_key: Vec<u8>,
    /// The total size, in bytes, of the changelog entries this user has
    /// stored. `0` at account creation, and kept in sync by
    /// `changelog::DefaultService::record` adding each new entry's size as
    /// it's recorded and `changelog::DefaultService::prune` removing what it
    /// deletes — never computed here from a `SUM` query.
    pub(super) total_size: u64,
    /// The user's preferred interface language, given by the SDK at account
    /// creation.
    pub(super) language: LanguageIdentifier,
    pub(super) created_at: SystemTime,
    pub(super) role: Role,
    /// The user's quotas: [`DEFAULT_USER_LIMITS`] (or
    /// [`ADMIN_USER_LIMITS`]) from registration until an admin sets others.
    pub(super) limits: UserLimits,
    /// When the user asked to delete itself, `None` until it does. A
    /// marked user can no longer sign in nor use its sessions, until
    /// `user_deletion`'s purge job deletes it.
    pub(super) deleted_at: Option<SystemTime>,
}

impl User {
    pub fn id(&self) -> Uuid {
        self.id
    }

    pub fn role(&self) -> Role {
        self.role
    }

    /// Read by `start_change_password` to recover the OPAQUE credential
    /// identifier for an account looked up by id rather than username.
    pub fn username(&self) -> &str {
        &self.username
    }

    pub fn opaque_record(&self) -> &[u8] {
        &self.opaque_record
    }

    pub fn encrypted_master_key(&self) -> &[u8] {
        &self.encrypted_master_key
    }

    /// Read by `errors::service` to localize a validation error's message
    /// into the user's preferred language.
    pub fn language(&self) -> &LanguageIdentifier {
        &self.language
    }

    pub fn created_at(&self) -> SystemTime {
        self.created_at
    }

    pub fn limits(&self) -> UserLimits {
        self.limits
    }

    pub fn total_size(&self) -> u64 {
        self.total_size
    }

    /// Whether the user asked to delete itself (see
    /// [`super::UsersService::mark_deleted`]).
    pub fn is_deleted(&self) -> bool {
        self.deleted_at.is_some()
    }
}

/// A new user to be created by the users service, once the client has
/// driven OPAQUE registration to its final step (see
/// [`super::UsersService::finish_registration`]).
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct NewUser {
    #[validate(
        length(min = MIN_USERNAME_LEN, max = MAX_USERNAME_LEN),
        custom(function = "username_charset")
    )]
    pub username: String,
    /// The client's serialized OPAQUE `RegistrationUpload`, to be turned
    /// into the record persisted in place of a password hash via
    /// `tools::opaque::OpaqueServer::registration_finish`.
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
    /// Name of the device opening the session created for this new user,
    /// chosen by the SDK/caller.
    #[validate(
        length(min = 1, max = MAX_DEVICE_NAME_LEN),
        custom(function = "device_name_charset")
    )]
    pub device_name: String,
    /// The user's master key, encrypted client-side. Opaque to the server:
    /// persisted as-is alongside the new user.
    #[validate(length(max = MAX_ENCRYPTED_MASTER_KEY_LEN))]
    pub encrypted_master_key: Vec<u8>,
    /// The user's preferred interface language as a BCP 47 tag (e.g. "en",
    /// "fr-CA"), chosen by the SDK/caller.
    #[validate(custom(function = "valid_language"))]
    pub language: String,
}

/// The outcome of a successful login: the authenticated user and the new
/// session opened for their device.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoggedInUser {
    pub(super) user: User,
    pub(super) session: Session,
}

/// The outcome of a login whose credentials checked out.
// Built once per login and immediately unpacked, so not worth boxing the
// larger variant over.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginOutcome {
    /// A new session was opened.
    LoggedIn(LoggedInUser),
    /// The user is already at its session limit: no session was opened,
    /// and none was closed.
    SessionLimitReached(SessionLimitReached),
}

/// Why a login didn't open a session: the user already has as many open
/// sessions as its quotas allow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionLimitReached {
    pub(super) max_sessions: u32,
    /// Every session the user has open that counts toward the limit
    /// (admin sessions don't), oldest first, for the user to pick one to
    /// replace.
    pub(super) sessions: Vec<Session>,
}

/// Builds a [`User`] filled with random-but-plausible data, overridable
/// field by field, for use in tests.
#[cfg(test)]
pub struct FakeUser {
    user: User,
}

#[cfg(test)]
impl FakeUser {
    pub fn new() -> Self {
        Self {
            user: User {
                id: Uuid::now_v7(),
                username: crate::testing::random_username(),
                opaque_record: crate::testing::random_bytes(192),
                encrypted_master_key: crate::testing::random_bytes(32),
                total_size: 0,
                language: crate::testing::random_language()
                    .parse()
                    .expect("random_language must produce a well-formed BCP 47 tag"),
                created_at: crate::testing::random_past_time(),
                role: Role::User,
                limits: UserLimits {
                    max_scripts: crate::testing::random_u64(50) as u32 + 1,
                    max_sessions: crate::testing::random_u64(10) as u32 + 1,
                    max_size: crate::testing::random_u64(1 << 30) + 1,
                },
                deleted_at: None,
            },
        }
    }

    pub fn with_id(mut self, id: Uuid) -> Self {
        self.user.id = id;
        self
    }

    pub fn with_username(mut self, username: impl Into<String>) -> Self {
        self.user.username = username.into();
        self
    }

    pub fn with_opaque_record(mut self, opaque_record: impl Into<Vec<u8>>) -> Self {
        self.user.opaque_record = opaque_record.into();
        self
    }

    pub fn with_encrypted_master_key(mut self, encrypted_master_key: impl Into<Vec<u8>>) -> Self {
        self.user.encrypted_master_key = encrypted_master_key.into();
        self
    }

    pub fn with_total_size(mut self, total_size: u64) -> Self {
        self.user.total_size = total_size;
        self
    }

    pub fn with_language(mut self, language: &str) -> Self {
        self.user.language = language
            .parse()
            .expect("with_language must be given a well-formed BCP 47 tag");
        self
    }

    pub fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.user.created_at = created_at;
        self
    }

    pub fn with_role(mut self, role: Role) -> Self {
        self.user.role = role;
        self
    }

    pub fn with_limits(mut self, limits: UserLimits) -> Self {
        self.user.limits = limits;
        self
    }

    pub fn with_deleted_at(mut self, deleted_at: SystemTime) -> Self {
        self.user.deleted_at = Some(deleted_at);
        self
    }

    pub fn build(self) -> User {
        self.user
    }
}

/// Builds a [`RecoveryKey`] filled with random-but-plausible data,
/// overridable field by field, for use in tests.
#[cfg(test)]
pub(crate) struct FakeRecoveryKey {
    recovery_key: RecoveryKey,
}

#[cfg(test)]
impl FakeRecoveryKey {
    pub(crate) fn new() -> Self {
        Self {
            recovery_key: RecoveryKey {
                verifier: crate::testing::random_bytes(32),
                encrypted_master_key: crate::testing::random_bytes(60),
                created_at: crate::testing::random_past_time(),
            },
        }
    }

    pub(crate) fn with_verifier(mut self, verifier: impl Into<Vec<u8>>) -> Self {
        self.recovery_key.verifier = verifier.into();
        self
    }

    pub(crate) fn with_encrypted_master_key(
        mut self,
        encrypted_master_key: impl Into<Vec<u8>>,
    ) -> Self {
        self.recovery_key.encrypted_master_key = encrypted_master_key.into();
        self
    }

    pub(crate) fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.recovery_key.created_at = created_at;
        self
    }

    pub(crate) fn build(self) -> RecoveryKey {
        self.recovery_key
    }
}

/// Builds a [`LoggedInUser`] filled with random-but-plausible data, keeping
/// `session.user_id` in sync with `user.id` by default so the pair stays
/// coherent, for use in tests.
#[cfg(test)]
pub(crate) struct FakeLoggedInUser {
    logged_in_user: LoggedInUser,
}

#[cfg(test)]
impl FakeLoggedInUser {
    pub(crate) fn new() -> Self {
        let user = FakeUser::new().build();
        let session = crate::domains::sessions::FakeSession::new()
            .with_user_id(user.id)
            .build();

        Self {
            logged_in_user: LoggedInUser { user, session },
        }
    }

    /// Replaces the user, and re-syncs `session.user_id` to the new user's
    /// id so the pair stays coherent.
    pub(crate) fn with_user(mut self, user: User) -> Self {
        let session = self.logged_in_user.session;
        self.logged_in_user.session = crate::domains::sessions::FakeSession::new()
            .with_id(session.id())
            .with_user_id(user.id)
            .with_name(session.name().to_string())
            .with_token(session.token().to_string())
            .with_created_at(session.created_at())
            .build();
        self.logged_in_user.user = user;
        self
    }

    pub(crate) fn with_session(mut self, session: Session) -> Self {
        self.logged_in_user.session = session;
        self
    }

    pub(crate) fn build(self) -> LoggedInUser {
        self.logged_in_user
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::FakeSession;

    #[test]
    fn accepts_ordinary_device_names() {
        for name in [
            "Pierre's iPhone",
            "Pierre’s MacBook",
            "Téléphone de Zoé 📱",
            "laptop",
            "Pixel 8 Pro (work) #2",
            "Ноутбук 💻",
            "📱\u{FE0F} phone \u{1F44D}\u{1F3FD}",
        ] {
            assert!(device_name_charset(name).is_ok(), "{name:?}");
        }
    }

    #[test]
    fn rejects_blank_or_disguised_device_names() {
        for name in [
            " ",
            "laptop\n",
            "laptop\u{7}",
            // "Pierre's enohPi", shown reversed as "Pierre's iPhone".
            "Pierre's \u{202E}enohPi",
            "lap\u{200B}top",
            "\u{2066}laptop\u{2069}",
            "\u{FEFF}laptop",
            // Exotic spaces, line separators, private-use and unassigned
            // code points aren't on the allowlist either.
            "lap\u{00A0}top",
            "lap\u{2028}top",
            "lap\u{E000}top",
            "lap\u{0378}top",
        ] {
            assert!(device_name_charset(name).is_err(), "{name:?}");
        }
    }

    #[test]
    fn fake_user_builds_with_plausible_defaults() {
        let user = FakeUser::new().build();

        assert!(!user.username.is_empty());
        assert!(!user.opaque_record.is_empty());
    }

    #[test]
    fn fake_user_with_methods_override_defaults() {
        let id = Uuid::now_v7();
        let limits = UserLimits {
            max_scripts: 7,
            max_sessions: 2,
            max_size: 1024,
        };
        let created_at = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);

        let user = FakeUser::new()
            .with_id(id)
            .with_username("pierre")
            .with_opaque_record(vec![9, 9, 9])
            .with_encrypted_master_key(vec![1, 2, 3])
            .with_total_size(42)
            .with_language("fr")
            .with_created_at(created_at)
            .with_limits(limits)
            .build();

        assert_eq!(
            user,
            User {
                id,
                username: "pierre".to_string(),
                opaque_record: vec![9, 9, 9],
                encrypted_master_key: vec![1, 2, 3],
                total_size: 42,
                language: "fr".parse().unwrap(),
                created_at,
                role: Role::User,
                limits,
                deleted_at: None,
            }
        );
    }

    #[test]
    fn fake_logged_in_user_keeps_the_session_user_id_in_sync_by_default() {
        let logged_in_user = FakeLoggedInUser::new().build();

        assert_eq!(logged_in_user.session.user_id(), logged_in_user.user.id);
    }

    #[test]
    fn with_user_resyncs_the_session_user_id() {
        let user = FakeUser::new().build();

        let logged_in_user = FakeLoggedInUser::new().with_user(user.clone()).build();

        assert_eq!(logged_in_user.user, user);
        assert_eq!(logged_in_user.session.user_id(), user.id);
    }

    #[test]
    fn with_session_overrides_the_default_session() {
        let session = FakeSession::new().build();

        let logged_in_user = FakeLoggedInUser::new()
            .with_session(session.clone())
            .build();

        assert_eq!(logged_in_user.session, session);
    }
}
