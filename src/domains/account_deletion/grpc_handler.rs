use std::sync::Arc;

use tonic::{Request, Response, Status};

use super::{
    AccountDeletionError, AccountDeletionService, FinishDeleteAccount, StartDeleteAccount,
};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("account_deletion.v1");
}

use proto::{
    FinishDeleteAccountRequest, FinishDeleteAccountResponse, StartDeleteAccountRequest,
    StartDeleteAccountResponse,
    account_deletion_service_server::{
        AccountDeletionService as AccountDeletionServiceTrait, AccountDeletionServiceServer,
    },
};

/// Builds the gRPC server for deleting one's own account. Authentication is
/// handled once for every RPC by `tools::auth::AuthLayer`, in `lib.rs`.
pub fn server(
    service: Arc<dyn AccountDeletionService>,
) -> AccountDeletionServiceServer<impl AccountDeletionServiceTrait> {
    AccountDeletionServiceServer::new(GrpcService { service })
}

struct GrpcService {
    service: Arc<dyn AccountDeletionService>,
}

/// Turns `err` into a status. A wrong password is `PERMISSION_DENIED`, not
/// `UNAUTHENTICATED`: the session itself is fine, and clients treat
/// `UNAUTHENTICATED` as a session the server no longer knows.
fn to_status(err: AccountDeletionError, action: &str) -> Status {
    match err {
        AccountDeletionError::InvalidInput(message) => Status::invalid_argument(message),
        AccountDeletionError::InvalidPassword => Status::permission_denied("invalid password"),
        AccountDeletionError::AdminAccount => {
            Status::failed_precondition("an admin account can't delete itself")
        }
        AccountDeletionError::NotFound => Status::not_found("user not found"),
        err @ AccountDeletionError::Storage(_) => {
            tracing::error!(error = %err, action, "account deletion RPC failed");
            Status::internal(format!("failed to {action}"))
        }
    }
}

#[tonic::async_trait]
impl AccountDeletionServiceTrait for GrpcService {
    async fn start_delete_account(
        &self,
        request: Request<StartDeleteAccountRequest>,
    ) -> Result<Response<StartDeleteAccountResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        let (deletion_id, opaque_response) = self
            .service
            .start_delete_account(StartDeleteAccount {
                user_id,
                opaque_request: request.opaque_request,
            })
            .await
            .map_err(|err| to_status(err, "start deleting the account"))?;

        Ok(Response::new(StartDeleteAccountResponse {
            deletion_id,
            opaque_response,
        }))
    }

    async fn finish_delete_account(
        &self,
        request: Request<FinishDeleteAccountRequest>,
    ) -> Result<Response<FinishDeleteAccountResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        self.service
            .finish_delete_account(FinishDeleteAccount {
                user_id,
                deletion_id: request.deletion_id,
                opaque_upload: request.opaque_upload,
            })
            .await
            .map_err(|err| to_status(err, "delete the account"))?;

        Ok(Response::new(FinishDeleteAccountResponse {}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::account_deletion::{DefaultAccountDeletionService, PurgeDeletedAccounts};
    use crate::domains::accounts::{
        AccountsService, DefaultAccountsService, PostgresAccountsStorage,
    };
    use crate::domains::attributes::{DefaultAttributesService, PostgresAttributesStorage};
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

    /// The handler on real services and a throwaway database, plus `users`
    /// and `sessions` to set the scene and check the outcome. Keep the
    /// database alive while they're used.
    struct Harness {
        grpc: GrpcService,
        users: Arc<dyn UsersService>,
        sessions: Arc<dyn SessionsService>,
        _db: TestDatabase,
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
        let attributes = Arc::new(DefaultAttributesService::new(
            Arc::new(PostgresAttributesStorage::new(pool.clone())),
            uuid.clone(),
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
        let service = Arc::new(DefaultAccountDeletionService::new(
            users.clone(),
            accounts,
            sessions.clone(),
            scripts,
            changelog,
            attributes,
            transactor,
        ));

        Harness {
            grpc: GrpcService { service },
            users,
            sessions,
            _db: pool,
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
    async fn delete_account(
        harness: &Harness,
        session: &Session,
        password: &str,
    ) -> Result<(), Status> {
        let mut rng = OsRng;
        let start = ClientLogin::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();
        let started = harness
            .grpc
            .start_delete_account(as_session(
                session,
                StartDeleteAccountRequest {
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
            .finish_delete_account(as_session(
                session,
                FinishDeleteAccountRequest {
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
    async fn deleting_ones_account_marks_it_then_the_purge_erases_it() {
        let harness = harness().await;
        let session = register(&harness, "alice", "correct horse").await;

        delete_account(&harness, &session, "correct horse")
            .await
            .unwrap();

        // Marked: it can't sign in anymore, nothing is erased yet.
        assert!(!user_exists(&harness, "alice").await);
        assert!(user_by_id(&harness, &session).await.unwrap().is_deleted());

        let purged = harness
            .grpc
            .service
            .purge_deleted_accounts(PurgeDeletedAccounts { limit: 10 })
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
        // The username is free again.
        register(&harness, "alice", "another password").await;
    }

    #[tokio::test]
    async fn a_wrong_password_is_permission_denied_and_deletes_nothing() {
        let harness = harness().await;
        let session = register(&harness, "alice", "correct horse").await;

        let status = delete_account(&harness, &session, "wrong")
            .await
            .unwrap_err();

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
            .start_delete_account(as_session(
                &alice,
                StartDeleteAccountRequest {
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
            .finish_delete_account(as_session(
                &bob,
                FinishDeleteAccountRequest {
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
    async fn an_admin_cant_delete_its_own_account() {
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

        let status = delete_account(&harness, &session, "correct horse")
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
            .start_delete_account(Request::new(StartDeleteAccountRequest {
                opaque_request: vec![1],
            }))
            .await
            .unwrap_err();

        assert_eq!(status.code(), tonic::Code::Unauthenticated);
    }
}
