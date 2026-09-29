mod service;

pub use service::DefaultErrorsService;

use crate::domains::users::User;

/// A sanitized, user-facing error: never carries the details of the
/// underlying [`garde::Report`] it was built from, since those describe
/// internal validation state rather than something safe to hand back to a
/// client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Error {}

/// Turns an internal `garde` validation error into a message safe to show
/// `user`.
pub trait ErrorsService: Send + Sync {
    fn validation_error_for_user(&self, guard_error: garde::Report, user: &User) -> Error;
}
