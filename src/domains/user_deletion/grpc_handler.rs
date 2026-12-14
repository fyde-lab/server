use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{FinishDeleteUser, StartDeleteUser, UserDeletionError, UserDeletionService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("user_deletion.v1");
}

use proto::{
    FinishDeleteUserRequest, FinishDeleteUserResponse, StartDeleteUserRequest,
    StartDeleteUserResponse,
    user_deletion_service_server::{
        UserDeletionService as UserDeletionServiceTrait, UserDeletionServiceServer,
    },
};

/// Builds the gRPC server for a user deleting itself. Authentication is
/// handled once for every RPC by `tools::auth::AuthLayer`, in `lib.rs`.
pub fn server(
    service: Arc<dyn UserDeletionService>,
) -> UserDeletionServiceServer<impl UserDeletionServiceTrait> {
    UserDeletionServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn UserDeletionService>,
}

/// Turns `err` into a status. A wrong password is `PERMISSION_DENIED`, not
/// `UNAUTHENTICATED`: the session itself is fine, and clients treat
/// `UNAUTHENTICATED` as a session the server no longer knows.
fn to_status(err: UserDeletionError, action: &str) -> Status {
    match err {
        UserDeletionError::InvalidInput(message) => Status::invalid_argument(message),
        UserDeletionError::InvalidPassword => Status::permission_denied("invalid password"),
        UserDeletionError::AdminUser => Status::failed_precondition("an admin can't delete itself"),
        UserDeletionError::NotFound => Status::not_found("user not found"),
        err @ UserDeletionError::Storage(_) => {
            tracing::error!(error = %err, action, "user deletion RPC failed");
            Status::internal(format!("failed to {action}"))
        }
    }
}

#[tonic::async_trait]
impl UserDeletionServiceTrait for GrpcService {
    async fn start_delete_user(
        &self,
        request: Request<StartDeleteUserRequest>,
    ) -> Result<Response<StartDeleteUserResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let (deletion_id, opaque_response) = self
            .service
            .start_delete_user(StartDeleteUser {
                user_id,
                opaque_request: request.opaque_request,
            })
            .await
            .map_err(|err| to_status(err, "start deleting the user"))?;

        Ok(Response::new(StartDeleteUserResponse {
            deletion_id,
            opaque_response,
        }))
    }

    async fn finish_delete_user(
        &self,
        request: Request<FinishDeleteUserRequest>,
    ) -> Result<Response<FinishDeleteUserResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        self.service
            .finish_delete_user(FinishDeleteUser {
                user_id,
                deletion_id: request.deletion_id,
                opaque_upload: request.opaque_upload,
            })
            .await
            .map_err(|err| to_status(err, "delete the user"))?;

        Ok(Response::new(FinishDeleteUserResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::accounts::{
        AccountsService, DefaultAccountsService, FetchAccountById, PostgresAccountsStorage,
    };
    use crate::domains::changelog::{
        DefaultService as DefaultChangelogService, PostgresChangelogStorage,
    };
    use crate::domains::errors::DefaultErrorsService;
    use crate::domains::icons::{DefaultIconsService, PostgresIconsStorage};
    use crate::domains::plans::{DefaultPlansService, PlansService, PostgresPlansStorage};
    use crate::domains::scripts::{DefaultScriptsService, PostgresScriptsStorage};
    use crate::domains::sessions::{
        DefaultSessionsService, NewSession, PostgresSessionsStorage, Session, SessionsService,
    };
    use crate::domains::user_deletion::{DefaultUserDeletionService, PurgeDeletedUsers};
    use crate::domains::users::{
        self, AdminBootstrap, DefaultUsersService, PostgresUsersStorage, Role, UsersService,
    };
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::opaque::{DefaultOpaqueServer, FydeCipherSuite};
    use crate::tools::postgres::TestDatabase;
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::transactor::PostgresTransactor;
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};
    use opaque_ke::rand::rngs::OsRng;
    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };

    /// The handler on real services and a throwaway database, plus `users`,
    /// `accounts` and `sessions` to set the scene and check the outcome.
    /// Keep the database alive while they're used.
    struct Harness {
        grpc: GrpcService,
        users: Arc<dyn UsersService>,
        accounts: Arc<dyn AccountsService>,
        sessions: Arc<dyn SessionsService>,
        db: TestDatabase,
    }

    async fn harness() -> Harness {
        let pool = TestDatabase::create().await.unwrap();
        let uuid: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);
        let clock = Arc::new(DefaultClockProvider);
        let transactor = Arc::new(PostgresTransactor::new(pool.clone()));

        let sessions: Arc<dyn SessionsService> = Arc::new(DefaultSessionsService::new(
            Arc::new(PostgresSessionsStorage::new(pool.clone())),
            uuid.clone(),
            Arc::new(DefaultTokenProvider),
            clock.clone(),
        ));
        let plans: Arc<dyn PlansService> = Arc::new(DefaultPlansService::new(Arc::new(
            PostgresPlansStorage::new(pool.clone()),
        )));
        let accounts: Arc<dyn AccountsService> = Arc::new(DefaultAccountsService::new(
            Arc::new(PostgresAccountsStorage::new(pool.clone())),
            plans,
            uuid.clone(),
            clock.clone(),
            transactor.clone(),
        ));
        let opaque = Arc::new(DefaultOpaqueServer::new(opaque_ke::ServerSetup::<
            FydeCipherSuite,
        >::new(&mut OsRng)));
        let users: Arc<dyn UsersService> = Arc::new(DefaultUsersService::new(
            Arc::new(PostgresUsersStorage::new(pool.clone())),
            uuid.clone(),
            sessions.clone(),
            accounts.clone(),
            clock.clone(),
            opaque,
            Arc::new(DefaultErrorsService::new()),
            transactor.clone(),
            AdminBootstrap::Username("root".to_string()),
        ));
        let changelog = Arc::new(DefaultChangelogService::new(
            Arc::new(PostgresChangelogStorage::new(pool.clone())),
            uuid.clone(),
            users.clone(),
            sessions.clone(),
            transactor.clone(),
        ));
        let icons = Arc::new(DefaultIconsService::new(
            Arc::new(PostgresIconsStorage::new(pool.clone())),
            uuid.clone(),
            clock.clone(),
            transactor.clone(),
        ));
        let scripts = Arc::new(DefaultScriptsService::new(
            Arc::new(PostgresScriptsStorage::new(pool.clone())),
            users.clone(),
            accounts.clone(),
            icons,
            uuid,
            clock,
            transactor.clone(),
        ));
        let service = Arc::new(DefaultUserDeletionService::new(
            users.clone(),
            accounts.clone(),
            sessions.clone(),
            scripts,
            changelog,
            transactor,
        ));

        Harness {
            grpc: GrpcService { service },
            users,
            accounts,
            sessions,
            db: pool,
        }
    }

    /// Registers `username` with `password` through a real OPAQUE client,
    /// and opens one more session for it, returned to call as.
    async fn register(harness: &Harness, username: &str, password: &str) -> Session {
        let mut rng = OsRng;
        let start =
            ClientRegistration::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();
        let response = harness
            .users
            .start_registration(users::StartRegistration {
                username: username.to_string(),
                opaque_request: start.message.serialize().to_vec(),
            })
            .await
            .unwrap();
        let finish = start
            .state
            .finish(
                &mut rng,
                password.as_bytes(),
                RegistrationResponse::deserialize(&response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();
        harness
            .users
            .finish_registration(users::NewUser {
                username: username.to_string(),
                opaque_upload: finish.message.serialize().to_vec(),
                device_name: "laptop".to_string(),
                encrypted_master_key: b"wrapped".to_vec(),
                language: "en".to_string(),
            })
            .await
            .unwrap();

        let user = harness
            .users
            .fetch_by_username(users::FetchByUsername {
                username: username.to_string(),
            })
            .await
            .unwrap()
            .unwrap();
        harness
            .sessions
            .create(NewSession {
                user_id: user.id(),
                name: "phone".to_string(),
                admin: false,
            })
            .await
            .unwrap()
    }

    fn as_session<T>(session: &Session, message: T) -> Request<T> {
        let mut request = Request::new(message);
        request.extensions_mut().insert(session.clone());
        request
    }

    /// Runs both steps as `session`, with `password`.
    async fn delete_user(
        harness: &Harness,
        session: &Session,
        password: &str,
    ) -> Result<(), Status> {
        let mut rng = OsRng;
        let start = ClientLogin::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();
        let started = harness
            .grpc
            .start_delete_user(as_session(
                session,
                StartDeleteUserRequest {
                    opaque_request: start.message.serialize().to_vec(),
                },
            ))
            .await?
            .into_inner();

        // A wrong password fails client-side first in a real client; send a
        // made-up finalization then, which the server must refuse.
        let opaque_upload = match start.state.finish(
            &mut rng,
            password.as_bytes(),
            CredentialResponse::deserialize(&started.opaque_response).unwrap(),
            ClientLoginFinishParameters::default(),
        ) {
            Ok(finish) => finish.message.serialize().to_vec(),
            Err(_) => vec![7; 64],
        };

        harness
            .grpc
            .finish_delete_user(as_session(
                session,
                FinishDeleteUserRequest {
                    deletion_id: started.deletion_id,
                    opaque_upload,
                },
            ))
            .await
            .map(|_| ())
    }

    async fn user_exists(harness: &Harness, username: &str) -> bool {
        harness
            .users
            .fetch_by_username(users::FetchByUsername {
                username: username.to_string(),
            })
            .await
            .unwrap()
            .is_some()
    }

    async fn user_by_id(harness: &Harness, session: &Session) -> Option<users::User> {
        harness
            .users
            .fetch_by_id(users::FetchUserById {
                user_id: session.user_id(),
            })
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn deleting_oneself_marks_it_then_the_purge_erases_it_with_its_account() {
        let harness = harness().await;
        let session = register(&harness, "alice", "correct horse").await;
        let account_id = user_by_id(&harness, &session).await.unwrap().account_id();
        // What alice stored, counted against her account.
        sqlx::query("UPDATE users SET total_size = 5 WHERE id = $1")
            .bind(session.user_id())
            .execute(&*harness.db)
            .await
            .unwrap();
        sqlx::query("UPDATE accounts SET total_size = 5 WHERE id = $1")
            .bind(account_id)
            .execute(&*harness.db)
            .await
            .unwrap();

        delete_user(&harness, &session, "correct horse")
            .await
            .unwrap();

        // Marked: it can't sign in anymore, nothing is erased yet.
        assert!(!user_exists(&harness, "alice").await);
        assert!(user_by_id(&harness, &session).await.unwrap().is_deleted());

        let purged = harness
            .grpc
            .service
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        assert_eq!(purged, 1);
        assert!(user_by_id(&harness, &session).await.is_none());
        assert!(
            harness
                .sessions
                .fetch_by_token(session.token())
                .await
                .unwrap()
                .is_none()
        );
        // She held her account: it went with her.
        assert!(
            harness
                .accounts
                .fetch_by_id(FetchAccountById { account_id })
                .await
                .unwrap()
                .is_none()
        );
        // The username is free again.
        register(&harness, "alice", "another password").await;
    }

    #[tokio::test]
    async fn the_purge_moves_a_deleted_holders_account_users_to_accounts_of_their_own() {
        let harness = harness().await;
        let alice = register(&harness, "alice", "correct horse").await;
        let bob = register(&harness, "bob", "battery staple").await;
        let account_id = user_by_id(&harness, &alice).await.unwrap().account_id();
        // What bob stores, counted against his account.
        harness
            .users
            .add_to_total_size(users::AddToTotalSize {
                user_id: bob.user_id(),
                delta_bytes: 7,
            })
            .await
            .unwrap();
        // Bob joins alice's account.
        harness
            .users
            .move_to_account(users::MoveToAccount {
                user_id: bob.user_id(),
                account_id: Some(account_id),
            })
            .await
            .unwrap();
        let account = harness
            .accounts
            .fetch_by_id(FetchAccountById { account_id })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(account.total_size(), 7);

        delete_user(&harness, &alice, "correct horse")
            .await
            .unwrap();
        let purged = harness
            .grpc
            .service
            .purge_deleted_users(PurgeDeletedUsers { limit: 10 })
            .await
            .unwrap();

        assert_eq!(purged, 1);
        assert!(
            harness
                .accounts
                .fetch_by_id(FetchAccountById { account_id })
                .await
                .unwrap()
                .is_none()
        );
        // Bob holds a new free account, with what he stores, and is still
        // signed in.
        let bob_user = user_by_id(&harness, &bob).await.unwrap();
        assert_eq!(bob_user.role(), Role::AccountHolder);
        assert_ne!(bob_user.account_id(), account_id);
        let account = harness
            .accounts
            .fetch_by_id(FetchAccountById {
                account_id: bob_user.account_id(),
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(account.principal_user_id(), bob.user_id());
        assert_eq!(account.plan_id(), "free");
        assert_eq!(account.total_size(), 7);
        assert!(
            harness
                .sessions
                .fetch_by_token(bob.token())
                .await
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn a_wrong_password_is_permission_denied_and_deletes_nothing() {
        let harness = harness().await;
        let session = register(&harness, "alice", "correct horse").await;

        let status = delete_user(&harness, &session, "wrong").await.unwrap_err();

        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert!(user_exists(&harness, "alice").await);
    }

    #[tokio::test]
    async fn another_users_deletion_id_deletes_nothing() {
        let harness = harness().await;
        let alice = register(&harness, "alice", "correct horse").await;
        let bob = register(&harness, "bobby", "battery staple").await;

        let mut rng = OsRng;
        let start = ClientLogin::<FydeCipherSuite>::start(&mut rng, b"correct horse").unwrap();
        let started = harness
            .grpc
            .start_delete_user(as_session(
                &alice,
                StartDeleteUserRequest {
                    opaque_request: start.message.serialize().to_vec(),
                },
            ))
            .await
            .unwrap()
            .into_inner();
        let finish = start
            .state
            .finish(
                &mut rng,
                b"correct horse",
                CredentialResponse::deserialize(&started.opaque_response).unwrap(),
                ClientLoginFinishParameters::default(),
            )
            .unwrap();

        // Bob replays Alice's proof under his own session.
        let status = harness
            .grpc
            .finish_delete_user(as_session(
                &bob,
                FinishDeleteUserRequest {
                    deletion_id: started.deletion_id,
                    opaque_upload: finish.message.serialize().to_vec(),
                },
            ))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::PermissionDenied);
        assert!(user_exists(&harness, "alice").await);
        assert!(user_exists(&harness, "bobby").await);
    }

    #[tokio::test]
    async fn an_admin_cant_delete_itself() {
        let harness = harness().await;
        let session = register(&harness, "root", "correct horse").await;
        let user = harness
            .users
            .fetch_by_username(users::FetchByUsername {
                username: "root".to_string(),
            })
            .await
            .unwrap()
            .unwrap();
        assert_eq!(user.role(), Role::Admin);

        let status = delete_user(&harness, &session, "correct horse")
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::FailedPrecondition);
        assert!(user_exists(&harness, "root").await);
    }

    #[tokio::test]
    async fn deleting_without_a_session_is_unauthenticated() {
        let harness = harness().await;

        let status = harness
            .grpc
            .start_delete_user(Request::new(StartDeleteUserRequest {
                opaque_request: vec![1],
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
