mod i18n;
mod service;

pub use service::DefaultErrorsService;

use crate::domains::users::User;

/// A sanitized, user-facing error: never carries the details of the
/// underlying [`validator::ValidationErrors`] it was built from, since those
/// describe internal validation state rather than something safe to hand
/// back to a client.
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
    /// operation.
    Forbidden,
    /// The request conflicts with existing state, e.g.
    /// `UsersError::UsernameTaken`.
    Conflict,
    /// The caller made too many attempts and must wait before trying
    /// again, e.g. `UsersError::TooManyFailedLogins`.
    TooManyRequests,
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

/// A single field-level validation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FieldError {
    pub field: String,
    pub code: ErrorCode,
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
    /// A stable, `SCREAMING_SNAKE_CASE` identifier for this code (e.g.
    /// `"STRING_TOO_LONG"`), suitable for a gRPC `BadRequest.FieldViolation`
    /// `reason` — a client should switch on this, never on [`Self::message`].
    pub fn code(&self) -> String {
        match self {
            Self::MissingField => "MISSING_FIELD".to_string(),
            Self::StringTooLong => "STRING_TOO_LONG".to_string(),
            Self::StringTooShort => "STRING_TOO_SHORT".to_string(),
            Self::OutOfRange => "OUT_OF_RANGE".to_string(),
            Self::InvalidCharacter => "INVALID_CHARACTER".to_string(),
            Self::InvalidFormat => "INVALID_FORMAT".to_string(),
            Self::InvalidPassword => "INVALID_PASSWORD".to_string(),
            Self::Custom(code) => code.to_uppercase(),
        }
    }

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

/// Turns `validator` results into sanitized, user-facing [`Error`]s, and
/// those into the `tonic::Status` sent back to a client.
pub trait ErrorsService: Send + Sync {
    /// Validates `input`. Always returns an [`ErrorType::Validation`] error
    /// carrying an [`ErrorDetails::ValidationError`] list, which is empty
    /// when `input` is valid.
    fn validate(&self, input: &dyn validator::Validate) -> Error;

    /// Converts a sanitized [`Error`] into the `tonic::Status` sent back to
    /// `user`, localizing any [`ErrorDetails::ValidationError`] field
    /// messages into `user`'s language.
    fn to_grpc_error(&self, error: Error, user: &User) -> tonic::Status;
}

impl From<ErrorType> for tonic::Code {
    fn from(code: ErrorType) -> Self {
        match code {
            ErrorType::Validation => Self::InvalidArgument,
            ErrorType::NotFound => Self::NotFound,
            ErrorType::Unauthorized => Self::Unauthenticated,
            ErrorType::Forbidden => Self::PermissionDenied,
            ErrorType::Conflict => Self::AlreadyExists,
            ErrorType::TooManyRequests => Self::ResourceExhausted,
            ErrorType::Unknown => Self::Internal,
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
            (ErrorType::TooManyRequests, tonic::Code::ResourceExhausted),
            (ErrorType::Unknown, tonic::Code::Internal),
        ];

        for (error_type, expected_code) in cases {
            assert_eq!(tonic::Code::from(error_type), expected_code);
        }
    }

    #[test]
    fn returns_the_fixed_english_message_for_each_error_code() {
        let cases = [
            (ErrorCode::MissingField, "this field is required"),
            (ErrorCode::StringTooLong, "this value is too long"),
            (ErrorCode::StringTooShort, "this value is too short"),
            (
                ErrorCode::OutOfRange,
                "this value is out of the allowed range",
            ),
            (
                ErrorCode::InvalidCharacter,
                "this value contains a character that isn't allowed here",
            ),
            (
                ErrorCode::InvalidFormat,
                "this value isn't in the expected format",
            ),
            (ErrorCode::InvalidPassword, "this password isn't allowed"),
        ];

        for (code, expected) in cases {
            assert_eq!(code.message(), expected);
        }

        assert_eq!(
            ErrorCode::Custom("some_code".to_string()).message(),
            "invalid value (some_code)"
        );
    }

    #[test]
    fn returns_a_screaming_snake_case_identifier_for_each_error_code() {
        let cases = [
            (ErrorCode::MissingField, "MISSING_FIELD"),
            (ErrorCode::StringTooLong, "STRING_TOO_LONG"),
            (ErrorCode::StringTooShort, "STRING_TOO_SHORT"),
            (ErrorCode::OutOfRange, "OUT_OF_RANGE"),
            (ErrorCode::InvalidCharacter, "INVALID_CHARACTER"),
            (ErrorCode::InvalidFormat, "INVALID_FORMAT"),
            (ErrorCode::InvalidPassword, "INVALID_PASSWORD"),
        ];

        for (code, expected) in cases {
            assert_eq!(code.code(), expected);
        }

        assert_eq!(
            ErrorCode::Custom("some_code".to_string()).code(),
            "SOME_CODE"
        );
    }

    #[test]
    fn parses_each_known_validator_code_string() {
        let cases = [
            ("missing_field", ErrorCode::MissingField),
            ("string_too_long", ErrorCode::StringTooLong),
            ("string_too_short", ErrorCode::StringTooShort),
            ("out_of_range", ErrorCode::OutOfRange),
            ("invalid_character", ErrorCode::InvalidCharacter),
            ("invalid_format", ErrorCode::InvalidFormat),
            ("invalid_password", ErrorCode::InvalidPassword),
        ];

        for (raw, expected) in cases {
            assert_eq!(ErrorCode::from(std::borrow::Cow::Borrowed(raw)), expected);
        }
    }

    #[test]
    fn maps_an_unrecognized_code_string_to_custom() {
        assert_eq!(
            ErrorCode::from(std::borrow::Cow::Borrowed("something_else")),
            ErrorCode::Custom("something_else".to_string())
        );
    }
}
