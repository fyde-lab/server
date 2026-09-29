mod service;

pub use service::DefaultErrorsService;

use crate::domains::users::User;

/// A sanitized, user-facing error: never carries the details of the
/// underlying [`garde::Report`] it was built from, since those describe
/// internal validation state rather than something safe to hand back to a
/// client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorCode,
    pub details: Option<ErrorDetails>,
}

/// The category of a user-facing [`Error`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorCode {
    /// The input failed validation.
    Validation,
    /// Anything not otherwise categorized.
    #[default]
    Unknown,
}

/// Additional, error-code-specific detail attached to an [`Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorDetails {
    ValidationError(Vec<FieldError>),
}

/// A single field-level validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub code: String,
    pub message: String,
}

/// Turns an internal `validator` validation error into a message safe to
/// show `user`.
pub trait ErrorsService: Send + Sync {
    fn validation_error_for_user(
        &self,
        validation_errors: validator::ValidationErrors,
        user: &User,
    ) -> Error;
}
