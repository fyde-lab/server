use crate::domains::users::User;

use super::{Error, ErrorCode, ErrorDetails, ErrorsService, FieldError};

/// The default [`ErrorsService`] implementation.
#[derive(Debug, Default)]
pub struct DefaultErrorsService {}

impl DefaultErrorsService {
    pub fn new() -> Self {
        Self {}
    }
}

impl ErrorsService for DefaultErrorsService {
    fn validation_error_for_user(
        &self,
        validation_errors: validator::ValidationErrors,
        _user: &User,
    ) -> Error {
        let field_errors = validation_errors
            .field_errors()
            .into_iter()
            .flat_map(|(field, errors)| {
                errors.iter().map(move |error| FieldError {
                    field: field.to_string(),
                    code: error.code.to_string(),
                    message: error
                        .message
                        .clone()
                        .map(|message| message.to_string())
                        .unwrap_or_default(),
                })
            })
            .collect();

        Error {
            code: ErrorCode::Validation,
            details: Some(ErrorDetails::ValidationError(field_errors)),
        }
    }
}

#[cfg(test)]
mod tests {
    use validator::{ValidationError, ValidationErrors};

    use crate::domains::users::FakeUser;

    use super::*;

    #[test]
    fn returns_a_validation_error_with_no_field_errors() {
        // Variables
        let user = FakeUser::new().build();

        // Run
        let error =
            DefaultErrorsService::new().validation_error_for_user(ValidationErrors::new(), &user);

        // Asserts
        assert_eq!(
            error,
            Error {
                code: ErrorCode::Validation,
                details: Some(ErrorDetails::ValidationError(vec![])),
            }
        );
    }

    #[test]
    fn returns_a_validation_error_with_the_report_field_errors() {
        // Variables
        let user = FakeUser::new().build();
        let mut errors = ValidationErrors::new();
        errors.add(
            "username",
            ValidationError::new("length").with_message("too short".into()),
        );

        // Run
        let error = DefaultErrorsService::new().validation_error_for_user(errors, &user);

        // Asserts
        assert_eq!(
            error,
            Error {
                code: ErrorCode::Validation,
                details: Some(ErrorDetails::ValidationError(vec![FieldError {
                    field: "username".to_string(),
                    code: "length".to_string(),
                    message: "too short".to_string(),
                }])),
            }
        );
    }
}
