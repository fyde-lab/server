mod i18n;
mod service;

pub use i18n::localize;
pub use service::DefaultErrorsService;

use crate::domains::users::User;

/// A sanitized, user-facing error: never carries the details of the
/// underlying [`garde::Report`] it was built from, since those describe
/// internal validation state rather than something safe to hand back to a
/// client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Error {
    pub code: ErrorType,
    pub details: Option<ErrorDetails>,
}

/// The category of a user-facing [`Error`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ErrorType {
    /// The input failed validation.
    Validation,
    /// The requested resource does not exist (or is invisible to the
    /// caller, e.g. `SessionsError::NotFound`, `UsersError::NotFound`,
    /// `ScriptsError::NotFound`).
    NotFound,
    /// The provided credentials were rejected, e.g.
    /// `UsersError::InvalidCredentials`, `OpaqueError::InvalidLogin`.
    Unauthorized,
    /// The caller is authenticated but not allowed to perform this
    /// operation, e.g. `ScriptsError::Forbidden`.
    Forbidden,
    /// The request conflicts with existing state, e.g.
    /// `UsersError::UsernameTaken`.
    Conflict,
    /// Anything not otherwise categorized (storage failures, protocol
    /// errors, and other internal errors not safe to detail to a client).
    #[default]
    Unknown,
}

/// Additional, error-code-specific detail attached to an [`Error`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorDetails {
    ValidationError(Vec<FieldError>),
}

/// A single field-level validation failure. `message` is always
/// `code.message()` — never text carried over from the underlying
/// `validator::ValidationError`, whose own `.message` is meant for
/// developers, not end users.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub code: ErrorCode,
    /// The original `validator::ValidationError` code string `code` was
    /// parsed from (e.g. `"string_too_long"`, or an unrecognized code that
    /// mapped to `ErrorCode::Custom`). Kept for logging/debugging — a
    /// client should switch on `code`, not this.
    pub raw_code: String,
    pub message: String,
}

/// The specific, business-meaningful reason a field failed validation.
/// Unlike `validator`'s own constraint names (`"length"`, `"range"`, ...),
/// each variant here names *why* the value was rejected, not *which*
/// low-level rule caught it — so a validator call site sets its
/// `ValidationError`'s code to one of these strings directly (e.g.
/// `ValidationError::new("string_too_long")`), not to `validator`'s
/// built-in code. `Custom` covers a code not in this set — treat it as a
/// bug to fix by adding a variant, not a case to build UI around.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ErrorCode {
    /// A required field was missing or empty.
    MissingField,
    /// A string field is longer than its allowed maximum.
    StringTooLong,
    /// A string field is shorter than its allowed minimum.
    StringTooShort,
    /// A numeric field falls outside its allowed range.
    OutOfRange,
    /// A string field contains a character outside its allowed charset.
    InvalidCharacter,
    /// A field's value doesn't match the shape it's expected to have
    /// (e.g. not valid UTF-8, not a well-formed email/URL/UUID).
    InvalidFormat,
    /// A submitted password doesn't meet the account's password
    /// requirements.
    InvalidPassword,
    /// A code this enum doesn't otherwise recognize.
    Custom(String),
}

impl ErrorCode {
    /// The fixed, user-facing wording for this code. Independent of
    /// whatever message a validator call site attached to its
    /// `ValidationError` — that message is for developers/logs, this one
    /// is what a client shows a human.
    pub fn message(&self) -> String {
        match self {
            Self::MissingField => "this field is required".to_string(),
            Self::StringTooLong => "this value is too long".to_string(),
            Self::StringTooShort => "this value is too short".to_string(),
            Self::OutOfRange => "this value is out of the allowed range".to_string(),
            Self::InvalidCharacter => {
                "this value contains a character that isn't allowed here".to_string()
            }
            Self::InvalidFormat => "this value isn't in the expected format".to_string(),
            Self::InvalidPassword => "this password isn't allowed".to_string(),
            Self::Custom(code) => format!("invalid value ({code})"),
        }
    }
}

impl From<std::borrow::Cow<'_, str>> for ErrorCode {
    fn from(code: std::borrow::Cow<'_, str>) -> Self {
        match code.as_ref() {
            "missing_field" => Self::MissingField,
            "string_too_long" => Self::StringTooLong,
            "string_too_short" => Self::StringTooShort,
            "out_of_range" => Self::OutOfRange,
            "invalid_character" => Self::InvalidCharacter,
            "invalid_format" => Self::InvalidFormat,
            "invalid_password" => Self::InvalidPassword,
            other => Self::Custom(other.to_string()),
        }
    }
}

/// Validates `input` and, if it fails, turns the resulting `validator`
/// validation error into a message safe to show `user`.
pub trait ErrorsService: Send + Sync {
    fn validate<T: validator::Validate>(&self, input: &T, user: &User) -> Error;
}

impl From<ErrorType> for tonic::Code {
    fn from(code: ErrorType) -> Self {
        match code {
            ErrorType::Validation => Self::InvalidArgument,
            ErrorType::NotFound => Self::NotFound,
            ErrorType::Unauthorized => Self::Unauthenticated,
            ErrorType::Forbidden => Self::PermissionDenied,
            ErrorType::Conflict => Self::AlreadyExists,
            ErrorType::Unknown => Self::Internal,
        }
    }
}

/// Turns a sanitized [`Error`] into the `tonic::Status` sent back to the
/// client, translating its [`ErrorType`] into the matching gRPC status code
/// and, for [`ErrorDetails::ValidationError`], attaching a standard
/// `google.rpc.BadRequest` detail so a client can programmatically read
/// which fields failed and why.
impl From<Error> for tonic::Status {
    fn from(error: Error) -> Self {
        use tonic_types::{ErrorDetails as GrpcErrorDetails, FieldViolation, StatusExt};

        let code = tonic::Code::from(error.code);

        match error.details {
            Some(ErrorDetails::ValidationError(field_errors)) => {
                let mut details = GrpcErrorDetails::new();
                details.set_bad_request(
                    field_errors
                        .into_iter()
                        .map(|field_error| FieldViolation {
                            field: field_error.field,
                            description: field_error.message,
                            reason: field_error.code.message(),
                            localized_message: None,
                        })
                        .collect::<Vec<_>>(),
                );

                tonic::Status::with_error_details(code, "validation failed", details)
            }
            None => tonic::Status::new(code, "an error occurred"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_each_error_type_to_the_matching_grpc_code() {
        let cases = [
            (ErrorType::Validation, tonic::Code::InvalidArgument),
            (ErrorType::NotFound, tonic::Code::NotFound),
            (ErrorType::Unauthorized, tonic::Code::Unauthenticated),
            (ErrorType::Forbidden, tonic::Code::PermissionDenied),
            (ErrorType::Conflict, tonic::Code::AlreadyExists),
            (ErrorType::Unknown, tonic::Code::Internal),
        ];

        for (error_type, expected_code) in cases {
            let status = tonic::Status::from(Error {
                code: error_type,
                details: None,
            });

            assert_eq!(status.code(), expected_code);
        }
    }

    #[test]
    fn attaches_a_bad_request_detail_for_validation_errors() {
        let status = tonic::Status::from(Error {
            code: ErrorType::Validation,
            details: Some(ErrorDetails::ValidationError(vec![FieldError {
                field: "username".to_string(),
                code: ErrorCode::StringTooShort,
                raw_code: "string_too_short".to_string(),
                message: ErrorCode::StringTooShort.message(),
            }])),
        });

        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        let details = <tonic::Status as tonic_types::StatusExt>::get_details_bad_request(&status)
            .expect("expected a BadRequest detail");
        assert_eq!(details.field_violations.len(), 1);
        assert_eq!(details.field_violations[0].field, "username");
        assert_eq!(
            details.field_violations[0].description,
            ErrorCode::StringTooShort.message()
        );
    }
}
