use uuid::Uuid;
use validator::Validate;

use crate::domains::users::MAX_LIST_DELETED_LIMIT;

const MAX_DELETION_ID_LEN: u64 = 64;
const MAX_OPAQUE_MESSAGE_LEN: u64 = 4096;

/// Input to [`super::AccountDeletionService::start_delete_account`].
/// `user_id` comes from the caller's authenticated session (see
/// `tools::auth`), never a request field, so it isn't validated here.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct StartDeleteAccount {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_request: Vec<u8>,
}

/// Input to [`super::AccountDeletionService::finish_delete_account`].
/// `user_id` comes from the caller's authenticated session, like
/// [`StartDeleteAccount`]'s.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct FinishDeleteAccount {
    pub user_id: Uuid,
    #[validate(length(min = 1, max = MAX_DELETION_ID_LEN))]
    pub deletion_id: String,
    #[validate(length(min = 1, max = MAX_OPAQUE_MESSAGE_LEN))]
    pub opaque_upload: Vec<u8>,
}

/// Input to [`super::AccountDeletionService::delete_user`]: a user id the
/// caller (`admin`, or this domain itself) already vetted.
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct DeleteUserData {
    pub user_id: Uuid,
}

/// Input for [`super::AccountDeletionService::purge_deleted_accounts`].
#[derive(Debug, Clone, PartialEq, Eq, Validate)]
pub struct PurgeDeletedAccounts {
    /// How many marked users each listing of the pass returns.
    #[validate(range(min = 1, max = MAX_LIST_DELETED_LIMIT))]
    pub limit: u32,
}
