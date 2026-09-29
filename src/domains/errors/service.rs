use crate::domains::users::User;

use super::{Error, ErrorsService};

/// The default [`ErrorsService`] implementation.
#[derive(Debug, Default)]
pub struct DefaultErrorsService {}

impl DefaultErrorsService {
    pub fn new() -> Self {
        Self {}
    }
}

impl ErrorsService for DefaultErrorsService {
    fn validation_error_for_user(&self, _guard_error: garde::Report, _user: &User) -> Error {
        Error {}
    }
}

#[cfg(test)]
mod tests {
    use garde::Report;

    use crate::domains::users::FakeUser;

    use super::*;

    #[test]
    fn returns_an_empty_error() {
        // Variables
        let user = FakeUser::new().build();

        // Run
        let error = DefaultErrorsService::new().validation_error_for_user(Report::new(), &user);

        // Asserts
        assert_eq!(error, Error {});
    }
}
