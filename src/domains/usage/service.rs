use std::sync::Arc;

use async_trait::async_trait;

use crate::domains::sessions::{ListUserSessions, SessionsService};
use crate::domains::users::{FetchUserById, UsersService};

use super::{GetUsage, Result, UsageError, UsageService, UserUsage};

/// Wraps another domain's failure as a [`UsageError::Storage`], prefixed
/// with what was being attempted.
fn storage_err<E: std::fmt::Display>(
    context: impl std::fmt::Display,
) -> impl FnOnce(E) -> UsageError {
    move |err| UsageError::Storage(format!("{context}: {err}"))
}

/// The default [`UsageService`] implementation, reading each figure from
/// the domain that owns it.
pub struct DefaultUsageService {
    users: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
}

impl DefaultUsageService {
    pub fn new(users: Arc<dyn UsersService>, sessions: Arc<dyn SessionsService>) -> Self {
        Self { users, sessions }
    }
}

#[async_trait]
impl UsageService for DefaultUsageService {
    async fn get(&self, input: GetUsage) -> Result<UserUsage> {
        let GetUsage { user_id } = input;

        // The session the caller authenticated with references this user,
        // so a missing one means inconsistent data, not a bad request.
        let user = self
            .users
            .fetch_by_id(FetchUserById { user_id })
            .await
            .map_err(storage_err(format!("failed to fetch user {user_id}")))?
            .ok_or_else(|| UsageError::Storage(format!("user {user_id} not found")))?;
        let open_sessions = self
            .sessions
            .list_by_user(ListUserSessions { user_id })
            .await
            .map_err(storage_err(format!(
                "failed to list the sessions of user {user_id}"
            )))?
            .iter()
            // Admin sessions don't count toward the session limit.
            .filter(|session| !session.is_admin())
            .count() as u64;

        Ok(UserUsage {
            limits: user.limits(),
            open_sessions,
            total_size: user.total_size(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::{FakeSession, MockSessionsService};
    use crate::domains::users::{FakeUser, MockUsersService, UserLimits};
    use mockall::predicate::*;
    use uuid::Uuid;

    /// Every dependency of [`DefaultUsageService`], as bare mocks each test
    /// sets its own expectations on.
    struct Mocks {
        users: MockUsersService,
        sessions: MockSessionsService,
    }

    impl Mocks {
        fn new() -> Self {
            Self {
                users: MockUsersService::new(),
                sessions: MockSessionsService::new(),
            }
        }

        fn service(self) -> DefaultUsageService {
            DefaultUsageService::new(Arc::new(self.users), Arc::new(self.sessions))
        }
    }

    #[tokio::test]
    async fn gathers_the_users_own_limits_and_usage() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let limits = UserLimits {
            max_sessions: 3,
            max_size: 100 * 1024 * 1024,
        };
        let user = FakeUser::new()
            .with_limits(limits)
            .with_total_size(1234)
            .build();
        // The admin session doesn't count toward the session limit, so it
        // isn't reported either.
        let sessions = vec![
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new().with_user_id(user.id()).build(),
            FakeSession::new()
                .with_user_id(user.id())
                .with_admin(true)
                .build(),
        ];

        // Mocks
        let returned = user.clone();
        mocks
            .users
            .expect_fetch_by_id()
            .with(eq(FetchUserById { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(Some(returned)));
        mocks
            .sessions
            .expect_list_by_user()
            .with(eq(ListUserSessions { user_id: user.id() }))
            .times(1)
            .return_once(move |_| Ok(sessions));

        // Run
        let usage = mocks
            .service()
            .get(GetUsage { user_id: user.id() })
            .await
            .unwrap();

        // Asserts
        assert_eq!(
            usage,
            UserUsage {
                limits,
                open_sessions: 2,
                total_size: 1234,
            }
        );
    }

    #[tokio::test]
    async fn fails_for_an_unknown_user() {
        // Init
        let mut mocks = Mocks::new();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));

        // Run
        let err = mocks
            .service()
            .get(GetUsage {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        assert!(matches!(err, UsageError::Storage(_)));
    }

    #[tokio::test]
    async fn wraps_another_domains_failure_with_context() {
        // Init
        let mut mocks = Mocks::new();

        // Variables
        let user = FakeUser::new().build();

        // Mocks
        mocks
            .users
            .expect_fetch_by_id()
            .return_once(move |_| Ok(Some(user)));
        mocks.sessions.expect_list_by_user().return_once(|_| {
            Err(crate::domains::sessions::SessionsError::Storage(
                "boom".to_string(),
            ))
        });

        // Run
        let err = mocks
            .service()
            .get(GetUsage {
                user_id: Uuid::now_v7(),
            })
            .await
            .unwrap_err();

        // Asserts
        let UsageError::Storage(message) = err;
        assert!(message.starts_with("failed to list the sessions of user"));
        assert!(message.ends_with("boom"));
    }
}
