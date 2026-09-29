use tonic_types::LocalizedMessage;

use crate::domains::users::User;

use super::{Error, ErrorCode, ErrorDetails, ErrorType, ErrorsService, FieldError, i18n};

/// The default [`ErrorsService`] implementation.
#[derive(Debug, Default)]
pub struct DefaultErrorsService {}

impl DefaultErrorsService {
    pub fn new() -> Self {
        Self {}
    }
}

impl ErrorsService for DefaultErrorsService {
    fn validate<T: validator::Validate>(&self, input: &T) -> Error {
        let validation_errors = input.validate().err().unwrap_or_default();

        let field_errors = validation_errors
            .field_errors()
            .into_iter()
            .flat_map(|(field, errors)| {
                errors.iter().map(move |error| {
                    let code = ErrorCode::from(error.code.clone());
                    FieldError {
                        field: field.to_string(),
                        code,
                    }
                })
            })
            .collect();

        Error {
            code: ErrorType::Validation,
            details: Some(ErrorDetails::ValidationError(field_errors)),
        }
    }

    fn to_grpc_error(&self, error: Error, user: &User) -> tonic::Status {
        use tonic_types::{ErrorDetails as GrpcErrorDetails, StatusExt};

        let code = tonic::Code::from(error.code);

        match error.details {
            Some(ErrorDetails::ValidationError(field_errors)) => {
                let mut details = GrpcErrorDetails::new();
                details.set_bad_request(
                    field_errors
                        .into_iter()
                        .map(|field_error| field_violation(field_error, user.language()))
                        .collect::<Vec<_>>(),
                );

                tonic::Status::with_error_details(code, "validation failed", details)
            }
            None => tonic::Status::new(code, "an error occurred"),
        }
    }
}

/// Builds the `google.rpc.BadRequest.FieldViolation` for `field_error`,
/// localizing its [`LocalizedMessage`] into `language`.
fn field_violation(
    field_error: FieldError,
    language: &unic_langid::LanguageIdentifier,
) -> tonic_types::FieldViolation {
    tonic_types::FieldViolation {
        field: field_error.field,
        description: field_error.code.message(),
        reason: field_error.code.code(),
        localized_message: Some(LocalizedMessage {
            locale: language.to_string(),
            message: i18n::localize(&field_error.code, language),
        }),
    }
}

#[cfg(test)]
mod tests {
    use validator::{Validate, ValidationError, ValidationErrors};

    use crate::domains::users::FakeUser;

    use super::*;

    struct ValidInput;

    impl Validate for ValidInput {
        fn validate(&self) -> Result<(), ValidationErrors> {
            Ok(())
        }
    }

    struct InvalidInput;

    impl Validate for InvalidInput {
        fn validate(&self) -> Result<(), ValidationErrors> {
            let mut errors = ValidationErrors::new();
            errors.add("username", ValidationError::new("string_too_short"));
            Err(errors)
        }
    }

    #[test]
    fn returns_a_validation_error_with_no_field_errors() {
        // Run
        let error = DefaultErrorsService::new().validate(&ValidInput);

        // Asserts
        assert_eq!(
            error,
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![])),
            }
        );
    }

    #[test]
    fn returns_a_validation_error_with_the_report_field_errors() {
        // Run
        let error = DefaultErrorsService::new().validate(&InvalidInput);

        // Asserts
        assert_eq!(
            error,
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![FieldError {
                    field: "username".to_string(),
                    code: ErrorCode::StringTooShort,
                }])),
            }
        );
    }

    #[test]
    fn converts_an_error_with_no_details_into_a_status_with_the_matching_code() {
        // Variables
        let user = FakeUser::new().build();

        // Run
        let status = DefaultErrorsService::new().to_grpc_error(
            Error {
                code: ErrorType::NotFound,
                details: None,
            },
            &user,
        );

        // Asserts
        assert_eq!(status.code(), tonic::Code::NotFound);
    }

    #[test]
    fn uses_the_fixed_english_message_and_code_regardless_of_user_language() {
        // Variables
        let user = FakeUser::new().with_language("fr").build();

        // Run
        let status = DefaultErrorsService::new().to_grpc_error(
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![FieldError {
                    field: "username".to_string(),
                    code: ErrorCode::StringTooShort,
                }])),
            },
            &user,
        );

        // Asserts
        assert_eq!(status.code(), tonic::Code::InvalidArgument);

        let details = <tonic::Status as tonic_types::StatusExt>::get_details_bad_request(&status)
            .expect("expected a BadRequest detail");
        assert_eq!(details.field_violations.len(), 1);
        assert_eq!(
            details.field_violations[0].description,
            ErrorCode::StringTooShort.message()
        );
    }

    #[test]
    fn includes_the_field_name_in_each_violation() {
        // Variables
        let user = FakeUser::new().with_language("fr").build();

        // Run
        let status = DefaultErrorsService::new().to_grpc_error(
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![FieldError {
                    field: "username".to_string(),
                    code: ErrorCode::StringTooShort,
                }])),
            },
            &user,
        );

        // Asserts
        let details = <tonic::Status as tonic_types::StatusExt>::get_details_bad_request(&status)
            .expect("expected a BadRequest detail");
        assert_eq!(details.field_violations[0].field, "username");
    }

    #[test]
    fn includes_a_violation_for_every_field_error() {
        // Variables
        let user = FakeUser::new().build();

        // Run
        let status = DefaultErrorsService::new().to_grpc_error(
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![
                    FieldError {
                        field: "username".to_string(),
                        code: ErrorCode::StringTooShort,
                    },
                    FieldError {
                        field: "email".to_string(),
                        code: ErrorCode::InvalidFormat,
                    },
                ])),
            },
            &user,
        );

        // Asserts
        let details = <tonic::Status as tonic_types::StatusExt>::get_details_bad_request(&status)
            .expect("expected a BadRequest detail");
        assert_eq!(details.field_violations.len(), 2);
        assert_eq!(details.field_violations[0].field, "username");
        assert_eq!(details.field_violations[1].field, "email");
    }

    #[test]
    fn returns_a_status_with_no_bad_request_detail_when_the_error_has_no_details() {
        // Variables
        let user = FakeUser::new().build();

        // Run
        let status = DefaultErrorsService::new().to_grpc_error(
            Error {
                code: ErrorType::Unknown,
                details: None,
            },
            &user,
        );

        // Asserts
        assert_eq!(status.code(), tonic::Code::Internal);
        assert!(
            <tonic::Status as tonic_types::StatusExt>::get_details_bad_request(&status).is_none()
        );
    }

    #[test]
    fn field_violation_localizes_the_message_into_the_given_language() {
        // Run
        let language = "fr".parse().unwrap();
        let violation = field_violation(
            FieldError {
                field: "username".to_string(),
                code: ErrorCode::StringTooShort,
            },
            &language,
        );

        // Asserts
        let localized_message = violation
            .localized_message
            .expect("expected a localized message");
        assert_eq!(localized_message.locale, "fr");
        assert_eq!(
            localized_message.message,
            i18n::localize(&ErrorCode::StringTooShort, &language)
        );
    }

    #[test]
    fn field_violation_falls_back_to_english_for_an_unsupported_language() {
        // Run
        let language = "xx".parse().unwrap();
        let violation = field_violation(
            FieldError {
                field: "username".to_string(),
                code: ErrorCode::StringTooShort,
            },
            &language,
        );

        // Asserts
        let localized_message = violation
            .localized_message
            .expect("expected a localized message");
        assert_eq!(localized_message.locale, "xx");
        assert_eq!(
            localized_message.message,
            i18n::localize(&ErrorCode::StringTooShort, &"en".parse().unwrap())
        );
    }
}
