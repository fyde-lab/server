use crate::domains::users::User;

use super::{Error, ErrorCode, ErrorDetails, ErrorType, ErrorsService, FieldError};

/// The default [`ErrorsService`] implementation.
#[derive(Debug, Default)]
pub struct DefaultErrorsService {}

impl DefaultErrorsService {
    pub fn new() -> Self {
        Self {}
    }
}

impl ErrorsService for DefaultErrorsService {
    fn validate<T: validator::Validate>(&self, input: &T, _user: &User) -> Error {
        let validation_errors = input.validate().err().unwrap_or_default();

        let field_errors = validation_errors
            .field_errors()
            .into_iter()
            .flat_map(|(field, errors)| {
                errors.iter().map(move |error| {
                    let code = ErrorCode::from(error.code.clone());
                    FieldError {
                        field: field.to_string(),
                        message: code.message(),
                        code,
                        raw_code: error.code.to_string(),
                    }
                })
            })
            .collect();

        Error {
            code: ErrorType::Validation,
            details: Some(ErrorDetails::ValidationError(field_errors)),
        }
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
        // Variables
        let user = FakeUser::new().build();

        // Run
        let error = DefaultErrorsService::new().validate(&ValidInput, &user);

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
        // Variables
        let user = FakeUser::new().build();

        // Run
        let error = DefaultErrorsService::new().validate(&InvalidInput, &user);

        // Asserts
        assert_eq!(
            error,
            Error {
                code: ErrorType::Validation,
                details: Some(ErrorDetails::ValidationError(vec![FieldError {
                    field: "username".to_string(),
                    code: ErrorCode::StringTooShort,
                    raw_code: "string_too_short".to_string(),
                    message: ErrorCode::StringTooShort.message(),
                }])),
            }
        );
    }
}
