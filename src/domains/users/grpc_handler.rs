use std::sync::Arc;

use tonic::{Request, Response, Status};
use uuid::Uuid;

use super::{
    DeleteRecoveryKey, FetchRecoveryKeyStatus, FinishChangePassword, FinishLogin, FinishRecovery,
    ListSessions, LoggedInUser, LoginOutcome, NewUser, RecoveryStarted, RevokeSession, Role,
    SessionLimitReached, SetRecoveryKey, StartChangePassword, StartLogin, StartRecovery,
    StartRegistration, User, UsersError, UsersService,
};
use crate::domains::errors::ErrorsService;
use crate::domains::sessions::{Session, SessionsError, SessionsService};
use crate::tools::auth;

pub mod proto {
    tonic::include_proto!("users.v1");
}

use proto::{
    DeleteRecoveryKeyRequest, DeleteRecoveryKeyResponse, FinishChangePasswordRequest,
    FinishChangePasswordResponse, FinishLoginRequest, FinishLoginResponse, FinishRecoveryRequest,
    FinishRecoveryResponse, FinishRegistrationRequest, FinishRegistrationResponse,
    GetRecoveryKeyStatusRequest, GetRecoveryKeyStatusResponse, ListSessionsRequest,
    ListSessionsResponse, LoginSucceeded, LogoutRequest, LogoutResponse, RevokeSessionRequest,
    RevokeSessionResponse, Role as ProtoRole, SessionInfo,
    SessionLimitReached as ProtoSessionLimitReached, SetRecoveryKeyRequest, SetRecoveryKeyResponse,
    StartChangePasswordRequest, StartChangePasswordResponse, StartLoginRequest, StartLoginResponse,
    StartRecoveryRequest, StartRecoveryResponse, StartRegistrationRequest,
    StartRegistrationResponse, finish_login_response,
    users_service_server::{UsersService as UsersServiceTrait, UsersServiceServer},
};

impl From<Role> for ProtoRole {
    fn from(role: Role) -> Self {
        match role {
            Role::Admin => ProtoRole::Admin,
            Role::User => ProtoRole::User,
        }
    }
}

impl From<Session> for SessionInfo {
    fn from(session: Session) -> Self {
        SessionInfo {
            id: session.id().to_string(),
            device_name: session.name().to_string(),
            created_at: to_unix_secs(session.created_at()),
            admin: session.is_admin(),
        }
    }
}

/// Builds the gRPC server for the users API. `service` is the sole
/// business-logic dependency; `sessions` opens a session at login and
/// closes it at logout.
///
/// `start_registration`, `finish_registration`, `start_login`,
/// `finish_login`, `start_recovery` and `finish_recovery` are exempt from the
/// `tools::auth::AuthLayer` middleware wired into the transport server in
/// `lib.rs` (see `tools::auth`'s `authenticate` for the exception itself):
/// they're how a caller establishes a session in the first place, so
/// requiring one would be circular. `logout` reads the session the middleware already authenticated
/// and stashed on the request via [`auth::session`], only to know which one
/// to revoke.
pub fn server(
    service: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
    errors_service: Arc<dyn ErrorsService>,
) -> UsersServiceServer<impl UsersServiceTrait> {
    UsersServiceServer::new(UsersGrpcService {
        service,
        sessions,
        errors_service,
    })
}

struct UsersGrpcService {
    service: Arc<dyn UsersService>,
    sessions: Arc<dyn SessionsService>,
    errors_service: Arc<dyn ErrorsService>,
}

impl UsersGrpcService {
    /// Converts `err` into the `tonic::Status` sent back to the caller, via
    /// the errors domain's sanitized [`ErrorsService::to_grpc_error`].
    /// None of these calls have an authenticated caller with a known
    /// language preference to localize into — registration and login happen
    /// before any session exists, and the two change-password calls don't
    /// expose the user's stored language through [`UsersService`] — so
    /// every response here is localized as an anonymous, English-speaking
    /// caller.
    fn to_status(&self, err: UsersError) -> Status {
        self.errors_service
            .to_grpc_error(err.into(), &anonymous_user())
    }
}

#[tonic::async_trait]
impl UsersServiceTrait for UsersGrpcService {
    /// First step of registering a new user: forwards the client's
    /// OPAQUE registration request to the service and returns its
    /// response.
    async fn start_registration(
        &self,
        request: Request<StartRegistrationRequest>,
    ) -> Result<Response<StartRegistrationResponse>, Status> {
        let request = request.into_inner();

        match self
            .service
            .start_registration(StartRegistration {
                username: request.username,
                opaque_request: request.opaque_request,
            })
            .await
        {
            Ok(opaque_response) => Ok(Response::new(StartRegistrationResponse { opaque_response })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to start registration");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Second and final step of registering a new user: persists the
    /// client's finalized OPAQUE registration record and opens a new
    /// session for it, named from `request.device_name`, failing with
    /// `ALREADY_EXISTS` if the username is already taken.
    async fn finish_registration(
        &self,
        request: Request<FinishRegistrationRequest>,
    ) -> Result<Response<FinishRegistrationResponse>, Status> {
        let request = request.into_inner();

        let new_user = NewUser {
            username: request.username,
            opaque_upload: request.opaque_upload,
            device_name: request.device_name,
            encrypted_master_key: request.encrypted_master_key,
            language: request.language,
        };

        match self.service.finish_registration(new_user).await {
            Ok(LoggedInUser { session, user }) => Ok(Response::new(FinishRegistrationResponse {
                session_token: session.token().to_string(),
                encrypted_master_key: user.encrypted_master_key().to_vec(),
                role: ProtoRole::from(user.role()) as i32,
                session_id: session.id().to_string(),
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to finish registration");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// First step of logging in: forwards the client's OPAQUE credential
    /// request to the service and returns its response alongside the
    /// `login_id` correlating this call with `finish_login`.
    async fn start_login(
        &self,
        request: Request<StartLoginRequest>,
    ) -> Result<Response<StartLoginResponse>, Status> {
        let request = request.into_inner();

        match self
            .service
            .start_login(StartLogin {
                username: request.username,
                opaque_request: request.opaque_request,
            })
            .await
        {
            Ok((login_id, opaque_response)) => Ok(Response::new(StartLoginResponse {
                login_id,
                opaque_response,
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to start login");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Second and final step of logging in: verifies the client's OPAQUE
    /// credential finalization against the exchange identified by
    /// `request.login_id` and opens a new session linked to the
    /// authenticated user, named from `request.device_name`, failing with
    /// `UNAUTHENTICATED` if the credentials are invalid or `login_id` is
    /// unknown. Answers with `session_limit_reached` instead if the user is
    /// already at its session limit, and fails with `NOT_FOUND` if
    /// `request.replace_session_id` isn't one of the user's sessions, and
    /// with `PERMISSION_DENIED` if `request.admin_session` is set for a user
    /// that isn't an admin.
    async fn finish_login(
        &self,
        request: Request<FinishLoginRequest>,
    ) -> Result<Response<FinishLoginResponse>, Status> {
        let request = request.into_inner();

        let replace_session_id = if request.replace_session_id.is_empty() {
            None
        } else {
            Some(Uuid::parse_str(&request.replace_session_id).map_err(|err| {
                Status::invalid_argument(format!("invalid replace_session_id: {err}"))
            })?)
        };

        match self
            .service
            .finish_login(FinishLogin {
                login_id: request.login_id,
                opaque_upload: request.opaque_upload,
                device_name: request.device_name,
                replace_session_id,
                admin_session: request.admin_session,
            })
            .await
        {
            Ok(LoginOutcome::LoggedIn(LoggedInUser { session, user })) => {
                Ok(Response::new(FinishLoginResponse {
                    result: Some(finish_login_response::Result::Succeeded(LoginSucceeded {
                        session_token: session.token().to_string(),
                        encrypted_master_key: user.encrypted_master_key().to_vec(),
                        role: ProtoRole::from(user.role()) as i32,
                        user_id: user.id().to_string(),
                        session_id: session.id().to_string(),
                    })),
                }))
            }
            Ok(LoginOutcome::SessionLimitReached(SessionLimitReached {
                max_sessions,
                sessions,
            })) => Ok(Response::new(FinishLoginResponse {
                result: Some(finish_login_response::Result::SessionLimitReached(
                    ProtoSessionLimitReached {
                        max_sessions,
                        sessions: sessions.into_iter().map(Into::into).collect(),
                    },
                )),
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to finish login");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Closes the session [`AuthMiddleware`][crate::tools::auth::AuthMiddleware]
    /// already authenticated this call against, failing with
    /// `UNAUTHENTICATED` if it's somehow gone by the time this runs.
    async fn logout(
        &self,
        request: Request<LogoutRequest>,
    ) -> Result<Response<LogoutResponse>, Status> {
        let token = auth::session(&request)?.token();

        match self.sessions.revoke(token).await {
            Ok(()) => Ok(Response::new(LogoutResponse {})),
            Err(SessionsError::NotFound) => {
                Err(Status::unauthenticated("invalid authorization token"))
            }
            Err(err) => {
                tracing::error!(error = %err, "failed to close session");
                Err(Status::internal("failed to close session"))
            }
        }
    }

    /// Lists the sessions open for the user behind the session
    /// [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] already
    /// authenticated this call against, flagging which one that is.
    async fn list_sessions(
        &self,
        request: Request<ListSessionsRequest>,
    ) -> Result<Response<ListSessionsResponse>, Status> {
        let session = auth::session(&request)?;
        let (user_id, current_session_id) = (session.user_id(), session.id());

        match self.service.list_sessions(ListSessions { user_id }).await {
            Ok(sessions) => Ok(Response::new(ListSessionsResponse {
                sessions: sessions.into_iter().map(Into::into).collect(),
                current_session_id: current_session_id.to_string(),
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to list sessions");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Closes one of the sessions of the user behind the session
    /// [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] already
    /// authenticated this call against, failing with `NOT_FOUND` if
    /// `request.session_id` isn't one of them.
    async fn revoke_session(
        &self,
        request: Request<RevokeSessionRequest>,
    ) -> Result<Response<RevokeSessionResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let session_id = Uuid::parse_str(&request.into_inner().session_id)
            .map_err(|err| Status::invalid_argument(format!("invalid session_id: {err}")))?;

        match self
            .service
            .revoke_session(RevokeSession {
                user_id,
                session_id,
            })
            .await
        {
            Ok(()) => Ok(Response::new(RevokeSessionResponse {})),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to revoke session");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// First step of changing the password of the user behind the
    /// session [`AuthMiddleware`][crate::tools::auth::AuthMiddleware]
    /// already authenticated this call against: forwards the client's
    /// OPAQUE registration request (derived from the new password) to the
    /// service and returns its response.
    async fn start_change_password(
        &self,
        request: Request<StartChangePasswordRequest>,
    ) -> Result<Response<StartChangePasswordResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let opaque_request = request.into_inner().opaque_request;

        match self
            .service
            .start_change_password(StartChangePassword {
                user_id,
                opaque_request,
            })
            .await
        {
            Ok(opaque_response) => Ok(Response::new(StartChangePasswordResponse {
                opaque_response,
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to start change password");
                }
                // A session's `user_id` naming no known user is reported
                // the same way as an outright invalid session, rather than
                // `NotFound`: it shouldn't be distinguishable from a stale
                // or forged token.
                let err = match err {
                    UsersError::NotFound => UsersError::InvalidCredentials,
                    other => other,
                };
                Err(self.to_status(err))
            }
        }
    }

    /// Second and final step of changing password: persists the client's
    /// finalized OPAQUE registration record and re-encrypted master key in
    /// place of the user's previous ones, and closes every other session
    /// of the user.
    async fn finish_change_password(
        &self,
        request: Request<FinishChangePasswordRequest>,
    ) -> Result<Response<FinishChangePasswordResponse>, Status> {
        let session = auth::session(&request)?;
        let (user_id, session_id) = (session.user_id(), session.id());
        let request = request.into_inner();

        match self
            .service
            .finish_change_password(FinishChangePassword {
                user_id,
                session_id,
                opaque_upload: request.opaque_upload,
                encrypted_master_key: request.encrypted_master_key,
            })
            .await
        {
            Ok(()) => Ok(Response::new(FinishChangePasswordResponse {})),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to finish change password");
                }
                // See `start_change_password`: an unknown `user_id` is
                // reported the same way as an invalid session.
                let err = match err {
                    UsersError::NotFound => UsersError::InvalidCredentials,
                    other => other,
                };
                Err(self.to_status(err))
            }
        }
    }

    /// Sets up (or regenerates) the recovery key of the user behind the
    /// session [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] already
    /// authenticated this call against.
    async fn set_recovery_key(
        &self,
        request: Request<SetRecoveryKeyRequest>,
    ) -> Result<Response<SetRecoveryKeyResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();
        let request = request.into_inner();

        match self
            .service
            .set_recovery_key(SetRecoveryKey {
                user_id,
                recovery_auth_key: request.recovery_auth_key,
                recovery_encrypted_master_key: request.recovery_encrypted_master_key,
            })
            .await
        {
            Ok(()) => Ok(Response::new(SetRecoveryKeyResponse {})),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to set recovery key");
                }
                // See `start_change_password`: an unknown `user_id` is
                // reported the same way as an invalid session.
                let err = match err {
                    UsersError::NotFound => UsersError::InvalidCredentials,
                    other => other,
                };
                Err(self.to_status(err))
            }
        }
    }

    /// Deletes the recovery key of the user behind the session
    /// [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] already
    /// authenticated this call against, if any.
    async fn delete_recovery_key(
        &self,
        request: Request<DeleteRecoveryKeyRequest>,
    ) -> Result<Response<DeleteRecoveryKeyResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();

        match self
            .service
            .delete_recovery_key(DeleteRecoveryKey { user_id })
            .await
        {
            Ok(()) => Ok(Response::new(DeleteRecoveryKeyResponse {})),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to delete recovery key");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Tells whether the user behind the session
    /// [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] already
    /// authenticated this call against has a recovery key, and since when.
    async fn get_recovery_key_status(
        &self,
        request: Request<GetRecoveryKeyStatusRequest>,
    ) -> Result<Response<GetRecoveryKeyStatusResponse>, Status> {
        let user_id = auth::session(&request)?.user_id();

        match self
            .service
            .fetch_recovery_key_status(FetchRecoveryKeyStatus { user_id })
            .await
        {
            Ok(created_at) => Ok(Response::new(GetRecoveryKeyStatusResponse {
                configured: created_at.is_some(),
                created_at: created_at.map(to_unix_secs).unwrap_or_default(),
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to fetch recovery key status");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// First step of recovering a user with its recovery key: forwards
    /// the proof of the recovery key and the OPAQUE registration request for
    /// the new password to the service, failing with `UNAUTHENTICATED` if the
    /// recovery key doesn't check out.
    async fn start_recovery(
        &self,
        request: Request<StartRecoveryRequest>,
    ) -> Result<Response<StartRecoveryResponse>, Status> {
        let request = request.into_inner();

        match self
            .service
            .start_recovery(StartRecovery {
                username: request.username,
                recovery_auth_key: request.recovery_auth_key,
                opaque_request: request.opaque_request,
            })
            .await
        {
            Ok(RecoveryStarted {
                opaque_response,
                recovery_encrypted_master_key,
            }) => Ok(Response::new(StartRecoveryResponse {
                opaque_response,
                recovery_encrypted_master_key,
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to start recovery");
                }
                Err(self.to_status(err))
            }
        }
    }

    /// Second and final step of recovering a user: replaces its password
    /// and opens a new session in place of every one it had, failing with
    /// `UNAUTHENTICATED` if the recovery key doesn't check out.
    async fn finish_recovery(
        &self,
        request: Request<FinishRecoveryRequest>,
    ) -> Result<Response<FinishRecoveryResponse>, Status> {
        let request = request.into_inner();

        match self
            .service
            .finish_recovery(FinishRecovery {
                username: request.username,
                recovery_auth_key: request.recovery_auth_key,
                opaque_upload: request.opaque_upload,
                encrypted_master_key: request.encrypted_master_key,
                device_name: request.device_name,
            })
            .await
        {
            Ok(LoggedInUser { session, user }) => Ok(Response::new(FinishRecoveryResponse {
                session_token: session.token().to_string(),
                role: ProtoRole::from(user.role()) as i32,
                session_id: session.id().to_string(),
            })),
            Err(err) => {
                if let UsersError::Storage(ref msg) = err {
                    tracing::error!(error = %msg, "failed to finish recovery");
                }
                Err(self.to_status(err))
            }
        }
    }
}

/// Converts a [`std::time::SystemTime`] to the Unix seconds used on the wire.
fn to_unix_secs(time: std::time::SystemTime) -> i64 {
    time.duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

/// A placeholder [`User`] used only to localize an error response for a
/// caller this handler has no real user to read the language of.
fn anonymous_user() -> User {
    User {
        id: Uuid::nil(),
        username: String::new(),
        opaque_record: Vec::new(),
        encrypted_master_key: Vec::new(),
        total_size: 0,
        language: unic_langid::langid!("en"),
        created_at: std::time::UNIX_EPOCH,
        role: Role::User,
        limits: crate::domains::users::DEFAULT_USER_LIMITS,
        deleted_at: None,
    }
}

#[cfg(test)]
mod tests {
    use crate::tools::postgres::TestDatabase;
    use std::sync::Arc;

    use opaque_ke::rand::rngs::OsRng;
    use opaque_ke::{
        ClientLogin, ClientLoginFinishParameters, ClientRegistration,
        ClientRegistrationFinishParameters, CredentialResponse, RegistrationResponse,
    };

    use super::*;
    use crate::domains::errors::DefaultErrorsService;
    use crate::domains::sessions::{DefaultSessionsService, FakeSession, PostgresSessionsStorage};
    use crate::domains::users::{DefaultUsersService, PostgresUsersStorage};
    use crate::tools::clock::DefaultClockProvider;
    use crate::tools::opaque::{DefaultOpaqueServer, FydeCipherSuite};
    use crate::tools::token::DefaultTokenProvider;
    use crate::tools::transactor::PostgresTransactor;
    use crate::tools::uuid::{DefaultUuidProvider, UuidProvider};

    /// The service under test, plus the database backing it, which must be
    /// kept alive for as long as the service is used: dropping it drops the
    /// database.
    async fn grpc_service() -> (UsersGrpcService, TestDatabase) {
        let pool = TestDatabase::create().await.unwrap();
        let uuid_provider: Arc<dyn UuidProvider> = Arc::new(DefaultUuidProvider);

        let sessions_storage = PostgresSessionsStorage::new(pool.clone());
        let sessions: Arc<dyn SessionsService> = Arc::new(DefaultSessionsService::new(
            Arc::new(sessions_storage),
            uuid_provider.clone(),
            Arc::new(DefaultTokenProvider),
            Arc::new(DefaultClockProvider),
        ));

        let errors_service: Arc<dyn ErrorsService> = Arc::new(DefaultErrorsService::new());
        let users_storage = PostgresUsersStorage::new(pool.clone());
        let mut rng = OsRng;
        let opaque = Arc::new(DefaultOpaqueServer::new(ServerSetupForTests::new(&mut rng)));
        let service: Arc<dyn UsersService> = Arc::new(DefaultUsersService::new(
            Arc::new(users_storage),
            uuid_provider,
            sessions.clone(),
            Arc::new(DefaultClockProvider),
            opaque,
            errors_service.clone(),
            Arc::new(PostgresTransactor::new(pool.clone())),
            crate::domains::users::AdminBootstrap::FirstUser,
        ));

        (
            UsersGrpcService {
                service,
                sessions,
                errors_service,
            },
            pool,
        )
    }

    type ServerSetupForTests = opaque_ke::ServerSetup<FydeCipherSuite>;

    /// Drives a full client-side OPAQUE registration against `grpc`,
    /// returning the record to send in a `FinishRegistrationRequest`.
    async fn opaque_register(grpc: &UsersGrpcService, username: &str, password: &str) -> Vec<u8> {
        let mut rng = OsRng;
        let start =
            ClientRegistration::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();

        let response = grpc
            .start_registration(Request::new(StartRegistrationRequest {
                username: username.to_string(),
                opaque_request: start.message.serialize().to_vec(),
            }))
            .await
            .unwrap()
            .into_inner()
            .opaque_response;

        let finish = start
            .state
            .finish(
                &mut rng,
                password.as_bytes(),
                RegistrationResponse::deserialize(&response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();

        finish.message.serialize().to_vec()
    }

    /// Drives a full client-side OPAQUE login against `grpc`, returning the
    /// session it opened. Panics if the server rejects the finalization or
    /// opens no session; use [`try_opaque_login`] to assert on those
    /// instead.
    async fn opaque_login(
        grpc: &UsersGrpcService,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> LoginSucceeded {
        match try_opaque_login(grpc, username, password, device_name)
            .await
            .unwrap()
            .result
        {
            Some(finish_login_response::Result::Succeeded(succeeded)) => succeeded,
            other => panic!("expected the login to open a session, got {other:?}"),
        }
    }

    async fn try_opaque_login(
        grpc: &UsersGrpcService,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> Result<FinishLoginResponse, Status> {
        try_opaque_login_replacing(grpc, username, password, device_name, "").await
    }

    /// Like [`try_opaque_login`], asking the server to close the session
    /// `replace_session_id` in favor of the new one.
    async fn try_opaque_login_replacing(
        grpc: &UsersGrpcService,
        username: &str,
        password: &str,
        device_name: &str,
        replace_session_id: &str,
    ) -> Result<FinishLoginResponse, Status> {
        try_opaque_login_with(
            grpc,
            username,
            password,
            device_name,
            replace_session_id,
            false,
        )
        .await
    }

    /// Like [`try_opaque_login_replacing`], asking for an admin session when
    /// `admin_session`.
    async fn try_opaque_login_with(
        grpc: &UsersGrpcService,
        username: &str,
        password: &str,
        device_name: &str,
        replace_session_id: &str,
        admin_session: bool,
    ) -> Result<FinishLoginResponse, Status> {
        let mut rng = OsRng;
        let start = ClientLogin::<FydeCipherSuite>::start(&mut rng, password.as_bytes()).unwrap();

        let start_response = grpc
            .start_login(Request::new(StartLoginRequest {
                username: username.to_string(),
                opaque_request: start.message.serialize().to_vec(),
            }))
            .await
            .unwrap()
            .into_inner();

        let finish = start.state.finish(
            &mut rng,
            password.as_bytes(),
            CredentialResponse::deserialize(&start_response.opaque_response).unwrap(),
            ClientLoginFinishParameters::default(),
        );
        let Ok(finish) = finish else {
            return Err(Status::unauthenticated(
                "client-detected invalid credentials",
            ));
        };

        grpc.finish_login(Request::new(FinishLoginRequest {
            login_id: start_response.login_id,
            opaque_upload: finish.message.serialize().to_vec(),
            device_name: device_name.to_string(),
            replace_session_id: replace_session_id.to_string(),
            admin_session,
        }))
        .await
        .map(Response::into_inner)
    }

    /// Unwraps a `FinishLoginResponse` expected to report the session limit.
    fn session_limit_reached(response: FinishLoginResponse) -> ProtoSessionLimitReached {
        match response.result {
            Some(finish_login_response::Result::SessionLimitReached(reached)) => reached,
            other => panic!("expected the session limit to be reached, got {other:?}"),
        }
    }

    async fn create_user(
        grpc: &UsersGrpcService,
        username: &str,
        password: &str,
        device_name: &str,
    ) -> FinishRegistrationResponse {
        let opaque_upload = opaque_register(grpc, username, password).await;

        grpc.finish_registration(Request::new(FinishRegistrationRequest {
            username: username.to_string(),
            opaque_upload,
            device_name: device_name.to_string(),
            encrypted_master_key: Vec::new(),
            language: "en".to_string(),
        }))
        .await
        .unwrap()
        .into_inner()
    }

    #[tokio::test]
    async fn registering_opens_a_session_and_returns_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let response = create_user(
            &grpc,
            "alice",
            "correct horse battery staple",
            "Pierre's iPhone",
        )
        .await;

        assert!(!response.session_token.is_empty());
    }

    #[tokio::test]
    async fn registering_says_which_session_it_opened() {
        let (grpc, _pool) = grpc_service().await;

        let response = create_user(&grpc, "alice", "correct horse battery staple", "device").await;
        let session = grpc
            .sessions
            .fetch_by_token(&response.session_token)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.session_id, session.id().to_string());
    }

    #[tokio::test]
    async fn registering_names_the_session_from_the_device_name_field() {
        let (grpc, _pool) = grpc_service().await;

        let token = create_user(
            &grpc,
            "alice",
            "correct horse battery staple",
            "Pierre's iPhone",
        )
        .await
        .session_token;
        let session = grpc.sessions.fetch_by_token(&token).await.unwrap().unwrap();

        assert_eq!(session.name(), "Pierre's iPhone");
    }

    #[tokio::test]
    async fn malformed_opaque_messages_are_invalid_arguments() {
        let (grpc, _pool) = grpc_service().await;

        let start_registration = grpc
            .start_registration(Request::new(StartRegistrationRequest {
                username: "alice".to_string(),
                opaque_request: vec![0xff; 7],
            }))
            .await
            .unwrap_err();
        let finish_registration = grpc
            .finish_registration(Request::new(FinishRegistrationRequest {
                username: "alice".to_string(),
                opaque_upload: vec![0xff; 7],
                device_name: "device".to_string(),
                encrypted_master_key: Vec::new(),
                language: "en".to_string(),
            }))
            .await
            .unwrap_err();
        let start_login = grpc
            .start_login(Request::new(StartLoginRequest {
                username: "alice".to_string(),
                opaque_request: vec![0xff; 7],
            }))
            .await
            .unwrap_err();

        for err in [start_registration, finish_registration, start_login] {
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{err:?}");
        }
    }

    #[tokio::test]
    async fn finish_registration_rejects_a_duplicate_username() {
        let (grpc, pool) = grpc_service().await;
        create_user(&grpc, "alice", "first-password", "device").await;

        let opaque_upload = opaque_register(&grpc, "alice", "second-password").await;
        let err = grpc
            .finish_registration(Request::new(FinishRegistrationRequest {
                username: "alice".to_string(),
                opaque_upload,
                device_name: "device".to_string(),
                encrypted_master_key: Vec::new(),
                language: "en".to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::AlreadyExists);
        // Nothing of the rejected registration is left: only the first
        // user's session.
        let sessions: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM sessions")
            .fetch_one(&*pool)
            .await
            .unwrap();
        assert_eq!(sessions, 1);
    }

    #[tokio::test]
    async fn login_returns_a_session_token_on_correct_credentials() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;

        let response = opaque_login(&grpc, "alice", "correct horse battery staple", "device").await;

        assert!(!response.session_token.is_empty());
    }

    #[tokio::test]
    async fn login_names_the_session_from_the_device_name_field() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;

        let token = opaque_login(
            &grpc,
            "alice",
            "correct horse battery staple",
            "fyde-cli/1.0",
        )
        .await
        .session_token;
        let session = grpc.sessions.fetch_by_token(&token).await.unwrap().unwrap();

        assert_eq!(session.name(), "fyde-cli/1.0");
    }

    #[tokio::test]
    async fn login_says_which_user_and_session_it_opened() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;

        let response = opaque_login(&grpc, "alice", "correct horse battery staple", "device").await;
        let session = grpc
            .sessions
            .fetch_by_token(&response.session_token)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(response.user_id, session.user_id().to_string());
        assert_eq!(response.session_id, session.id().to_string());
    }

    #[tokio::test]
    async fn login_rejects_incorrect_credentials() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;

        let err = try_opaque_login(&grpc, "alice", "wrong password", "device")
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn login_rejects_an_unknown_username() {
        let (grpc, _pool) = grpc_service().await;

        let err = try_opaque_login(&grpc, "nobody", "whatever", "device")
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    // The first user ever registered is the admin, with the admin limits (3
    // sessions); every later one has the default ones (1 session), which the
    // session opened at registration already fills.

    #[tokio::test]
    async fn login_reports_the_session_limit_once_reached() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "admin", "admin password", "device").await;
        let registration = create_user(&grpc, "bob", "bob password", "Bob's laptop").await;

        let response = try_opaque_login(&grpc, "bob", "bob password", "Bob's phone")
            .await
            .unwrap();

        let reached = session_limit_reached(response);
        assert_eq!(reached.max_sessions, 1);
        assert_eq!(reached.sessions.len(), 1);
        assert_eq!(reached.sessions[0].device_name, "Bob's laptop");
        // No session was opened: only the registration's is left.
        let session = grpc
            .sessions
            .fetch_by_token(&registration.session_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(reached.sessions[0].id, session.id().to_string());
    }

    #[tokio::test]
    async fn login_follows_the_users_own_session_limit() {
        let (grpc, pool) = grpc_service().await;
        create_user(&grpc, "admin", "admin password", "device").await;
        create_user(&grpc, "bob", "bob password", "Bob's laptop").await;
        create_user(&grpc, "carol", "carol password", "Carol's laptop").await;
        // Bob alone is allowed a second session.
        sqlx::query("UPDATE users SET max_sessions = 2 WHERE username = 'bob'")
            .execute(&*pool)
            .await
            .unwrap();

        let bob = try_opaque_login(&grpc, "bob", "bob password", "Bob's phone")
            .await
            .unwrap();
        let carol = try_opaque_login(&grpc, "carol", "carol password", "Carol's phone")
            .await
            .unwrap();

        assert!(matches!(
            bob.result,
            Some(finish_login_response::Result::Succeeded(_))
        ));
        // Carol's limit is still 1, whatever others have open.
        let reached = session_limit_reached(carol);
        assert_eq!(reached.max_sessions, 1);
        assert_eq!(reached.sessions.len(), 1);
        assert_eq!(reached.sessions[0].device_name, "Carol's laptop");
        let reached = session_limit_reached(
            try_opaque_login(&grpc, "bob", "bob password", "Bob's tablet")
                .await
                .unwrap(),
        );
        assert_eq!(reached.max_sessions, 2);
        assert_eq!(reached.sessions.len(), 2);
    }

    #[tokio::test]
    async fn an_admin_session_is_refused_to_a_user_that_isnt_an_admin() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "admin", "admin password", "device").await;
        create_user(&grpc, "bob", "bob password", "Bob's laptop").await;

        let err = try_opaque_login_with(&grpc, "bob", "bob password", "panel", "", true)
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn an_admin_session_isnt_counted_toward_the_users_session_limit() {
        let (grpc, _pool) = grpc_service().await;
        // The admin limits allow 3 sessions: fill them.
        create_user(&grpc, "admin", "admin password", "device 1").await;
        opaque_login(&grpc, "admin", "admin password", "device 2").await;
        opaque_login(&grpc, "admin", "admin password", "device 3").await;

        // An admin session still opens...
        let response = try_opaque_login_with(&grpc, "admin", "admin password", "panel", "", true)
            .await
            .unwrap();
        let Some(finish_login_response::Result::Succeeded(panel)) = response.result else {
            panic!("expected the admin session to open");
        };

        // ...is listed as one...
        let mut request = Request::new(ListSessionsRequest {});
        let session = grpc
            .sessions
            .fetch_by_token(&panel.session_token)
            .await
            .unwrap()
            .unwrap();
        request.extensions_mut().insert(session);
        let listed = grpc.list_sessions(request).await.unwrap().into_inner();
        assert_eq!(listed.sessions.len(), 4);
        assert_eq!(
            listed
                .sessions
                .iter()
                .filter(|s| s.admin)
                .map(|s| s.device_name.as_str())
                .collect::<Vec<_>>(),
            vec!["panel"]
        );

        // ...and isn't among the sessions a regular login may replace.
        let reached = session_limit_reached(
            try_opaque_login(&grpc, "admin", "admin password", "device 4")
                .await
                .unwrap(),
        );
        assert_eq!(reached.max_sessions, 3);
        assert_eq!(reached.sessions.len(), 3);
        assert!(reached.sessions.iter().all(|s| !s.admin));
    }

    #[tokio::test]
    async fn login_replacing_a_session_closes_it_and_opens_a_new_one() {
        let (grpc, pool) = grpc_service().await;
        create_user(&grpc, "admin", "admin password", "device").await;
        let registration = create_user(&grpc, "bob", "bob password", "Bob's laptop").await;
        let reached = session_limit_reached(
            try_opaque_login(&grpc, "bob", "bob password", "Bob's phone")
                .await
                .unwrap(),
        );

        let response = try_opaque_login_replacing(
            &grpc,
            "bob",
            "bob password",
            "Bob's phone",
            &reached.sessions[0].id,
        )
        .await
        .unwrap();

        let Some(finish_login_response::Result::Succeeded(succeeded)) = response.result else {
            panic!("expected the login to open a session");
        };
        let replaced = grpc
            .sessions
            .fetch_by_token(&registration.session_token)
            .await
            .unwrap();
        assert_eq!(replaced, None);
        let session = grpc
            .sessions
            .fetch_by_token(&succeeded.session_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(session.name(), "Bob's phone");
        // Admin's session plus bob's new one.
        let sessions: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM sessions WHERE revoked_at IS NULL")
                .fetch_one(&*pool)
                .await
                .unwrap();
        assert_eq!(sessions, 2);
    }

    #[tokio::test]
    async fn login_cannot_replace_another_users_session() {
        let (grpc, _pool) = grpc_service().await;
        let admin = create_user(&grpc, "admin", "admin password", "device").await;
        create_user(&grpc, "bob", "bob password", "Bob's laptop").await;
        let admin_session = grpc
            .sessions
            .fetch_by_token(&admin.session_token)
            .await
            .unwrap()
            .unwrap();

        let err = try_opaque_login_replacing(
            &grpc,
            "bob",
            "bob password",
            "Bob's phone",
            &admin_session.id().to_string(),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
        let still_open = grpc
            .sessions
            .fetch_by_token(&admin.session_token)
            .await
            .unwrap();
        assert_eq!(still_open, Some(admin_session));
    }

    #[tokio::test]
    async fn login_rejects_a_malformed_replace_session_id() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;

        let err = try_opaque_login_replacing(
            &grpc,
            "alice",
            "correct horse battery staple",
            "device",
            "not-a-uuid",
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn logout_revokes_the_session() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "correct horse battery staple", "device").await;
        let login = opaque_login(&grpc, "alice", "correct horse battery staple", "device").await;

        let mut request = Request::new(LogoutRequest {});
        request.extensions_mut().insert(
            FakeSession::new()
                .with_token(login.session_token.clone())
                .build(),
        );
        grpc.logout(request).await.unwrap();

        let session = grpc
            .sessions
            .fetch_by_token(&login.session_token)
            .await
            .unwrap();
        assert_eq!(session, None);
    }

    #[tokio::test]
    async fn logout_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .logout(Request::new(LogoutRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    /// Builds a request authenticated as the session behind `token`, as
    /// [`AuthMiddleware`][crate::tools::auth::AuthMiddleware] would.
    async fn authenticated<T>(grpc: &UsersGrpcService, token: &str, message: T) -> Request<T> {
        let session = grpc.sessions.fetch_by_token(token).await.unwrap().unwrap();
        let mut request = Request::new(message);
        request.extensions_mut().insert(session);
        request
    }

    #[tokio::test]
    async fn list_sessions_lists_the_users_own_sessions_and_flags_the_current_one() {
        let (grpc, _pool) = grpc_service().await;
        // The first user is the admin, whose limits allow several sessions.
        let registration = create_user(&grpc, "alice", "alice password", "Alice's laptop").await;
        let login = opaque_login(&grpc, "alice", "alice password", "Alice's phone").await;
        create_user(&grpc, "bob", "bob password", "Bob's laptop").await;

        let request = authenticated(&grpc, &login.session_token, ListSessionsRequest {}).await;
        let response = grpc.list_sessions(request).await.unwrap().into_inner();

        let names: Vec<_> = response
            .sessions
            .iter()
            .map(|session| session.device_name.as_str())
            .collect();
        assert_eq!(names, ["Alice's laptop", "Alice's phone"]);
        let current = grpc
            .sessions
            .fetch_by_token(&login.session_token)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.current_session_id, current.id().to_string());
        assert_ne!(registration.session_token, login.session_token);
    }

    #[tokio::test]
    async fn list_sessions_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .list_sessions(Request::new(ListSessionsRequest {}))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn revoke_session_closes_one_of_the_users_sessions() {
        let (grpc, _pool) = grpc_service().await;
        let registration = create_user(&grpc, "alice", "alice password", "Alice's laptop").await;
        let login = opaque_login(&grpc, "alice", "alice password", "Alice's phone").await;
        let laptop = grpc
            .sessions
            .fetch_by_token(&registration.session_token)
            .await
            .unwrap()
            .unwrap();

        let request = authenticated(
            &grpc,
            &login.session_token,
            RevokeSessionRequest {
                session_id: laptop.id().to_string(),
            },
        )
        .await;
        grpc.revoke_session(request).await.unwrap();

        let closed = grpc
            .sessions
            .fetch_by_token(&registration.session_token)
            .await
            .unwrap();
        assert_eq!(closed, None);
        let still_open = grpc
            .sessions
            .fetch_by_token(&login.session_token)
            .await
            .unwrap();
        assert!(still_open.is_some());
    }

    #[tokio::test]
    async fn revoke_session_cannot_close_another_users_session() {
        let (grpc, _pool) = grpc_service().await;
        let admin = create_user(&grpc, "admin", "admin password", "device").await;
        let bob = create_user(&grpc, "bob", "bob password", "Bob's laptop").await;
        let admin_session = grpc
            .sessions
            .fetch_by_token(&admin.session_token)
            .await
            .unwrap()
            .unwrap();

        let request = authenticated(
            &grpc,
            &bob.session_token,
            RevokeSessionRequest {
                session_id: admin_session.id().to_string(),
            },
        )
        .await;
        let err = grpc.revoke_session(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::NotFound);
        let still_open = grpc
            .sessions
            .fetch_by_token(&admin.session_token)
            .await
            .unwrap();
        assert_eq!(still_open, Some(admin_session));
    }

    #[tokio::test]
    async fn revoke_session_rejects_a_malformed_session_id() {
        let (grpc, _pool) = grpc_service().await;
        let registration = create_user(&grpc, "alice", "alice password", "device").await;

        let request = authenticated(
            &grpc,
            &registration.session_token,
            RevokeSessionRequest {
                session_id: "not-a-uuid".to_string(),
            },
        )
        .await;
        let err = grpc.revoke_session(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
    }

    #[tokio::test]
    async fn revoke_session_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .revoke_session(Request::new(RevokeSessionRequest {
                session_id: uuid::Uuid::now_v7().to_string(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    /// Drives a full client-side OPAQUE registration for a password change
    /// against `grpc`, authenticated as `user_id`, returning the record to
    /// send in a `FinishChangePasswordRequest`.
    async fn opaque_change_password(
        grpc: &UsersGrpcService,
        user_id: uuid::Uuid,
        new_password: &str,
    ) -> Vec<u8> {
        let mut rng = OsRng;
        let start = ClientRegistration::<FydeCipherSuite>::start(&mut rng, new_password.as_bytes())
            .unwrap();

        let mut request = Request::new(StartChangePasswordRequest {
            opaque_request: start.message.serialize().to_vec(),
        });
        request
            .extensions_mut()
            .insert(FakeSession::new().with_user_id(user_id).build());
        let response = grpc
            .start_change_password(request)
            .await
            .unwrap()
            .into_inner()
            .opaque_response;

        let finish = start
            .state
            .finish(
                &mut rng,
                new_password.as_bytes(),
                RegistrationResponse::deserialize(&response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();

        finish.message.serialize().to_vec()
    }

    async fn user_id_for(grpc: &UsersGrpcService, username: &str) -> uuid::Uuid {
        grpc.service
            .fetch_by_username(crate::domains::users::FetchByUsername {
                username: username.to_string(),
            })
            .await
            .unwrap()
            .unwrap()
            .id()
    }

    #[tokio::test]
    async fn change_password_lets_a_new_password_log_in() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "old password", "device").await;
        let user_id = user_id_for(&grpc, "alice").await;

        let opaque_upload = opaque_change_password(&grpc, user_id, "new password").await;
        let mut finish_request = Request::new(FinishChangePasswordRequest {
            opaque_upload,
            encrypted_master_key: b"new-encrypted-master-key".to_vec(),
        });
        finish_request
            .extensions_mut()
            .insert(FakeSession::new().with_user_id(user_id).build());
        grpc.finish_change_password(finish_request).await.unwrap();

        let response = opaque_login(&grpc, "alice", "new password", "device").await;
        assert_eq!(response.encrypted_master_key, b"new-encrypted-master-key");
    }

    #[tokio::test]
    async fn change_password_rejects_the_old_password_afterwards() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "old password", "device").await;
        let user_id = user_id_for(&grpc, "alice").await;

        let opaque_upload = opaque_change_password(&grpc, user_id, "new password").await;
        let mut finish_request = Request::new(FinishChangePasswordRequest {
            opaque_upload,
            encrypted_master_key: b"new-encrypted-master-key".to_vec(),
        });
        finish_request
            .extensions_mut()
            .insert(FakeSession::new().with_user_id(user_id).build());
        grpc.finish_change_password(finish_request).await.unwrap();

        let err = try_opaque_login(&grpc, "alice", "old password", "device")
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn change_password_closes_every_other_session_of_the_user() {
        let (grpc, pool) = grpc_service().await;
        let registered = create_user(&grpc, "alice", "old password", "laptop").await;
        let user_id = user_id_for(&grpc, "alice").await;
        // A second device, e.g. a stolen phone still holding its token.
        let phone = grpc
            .sessions
            .create(crate::domains::sessions::NewSession {
                user_id,
                name: "phone".to_string(),
                admin: false,
            })
            .await
            .unwrap();
        let laptop = grpc
            .sessions
            .fetch_by_token(&registered.session_token)
            .await
            .unwrap()
            .unwrap();

        let opaque_upload = opaque_change_password(&grpc, user_id, "new password").await;
        let mut finish_request = Request::new(FinishChangePasswordRequest {
            opaque_upload,
            encrypted_master_key: b"new-encrypted-master-key".to_vec(),
        });
        finish_request.extensions_mut().insert(laptop.clone());
        grpc.finish_change_password(finish_request).await.unwrap();

        let remaining: Vec<uuid::Uuid> =
            sqlx::query_scalar("SELECT id FROM sessions WHERE user_id = $1 AND revoked_at IS NULL")
                .bind(user_id)
                .fetch_all(&*pool)
                .await
                .unwrap();
        assert_eq!(remaining, vec![laptop.id()]);
        assert!(
            grpc.sessions
                .fetch_by_token(phone.token())
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn change_password_rejects_an_empty_encrypted_master_key() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "old password", "device").await;
        let user_id = user_id_for(&grpc, "alice").await;

        let opaque_upload = opaque_change_password(&grpc, user_id, "new password").await;
        let mut finish_request = Request::new(FinishChangePasswordRequest {
            opaque_upload,
            encrypted_master_key: Vec::new(),
        });
        finish_request
            .extensions_mut()
            .insert(FakeSession::new().with_user_id(user_id).build());
        let err = grpc
            .finish_change_password(finish_request)
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::InvalidArgument);
        // The old password still works.
        try_opaque_login(&grpc, "alice", "old password", "device")
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn start_change_password_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .start_change_password(Request::new(StartChangePasswordRequest {
                opaque_request: Vec::new(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn finish_change_password_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .finish_change_password(Request::new(FinishChangePasswordRequest {
                opaque_upload: Vec::new(),
                encrypted_master_key: Vec::new(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn logout_rejects_an_invalid_token() {
        let (grpc, _pool) = grpc_service().await;

        let mut request = Request::new(LogoutRequest {});
        request
            .extensions_mut()
            .insert(FakeSession::new().with_token("not-a-real-token").build());

        let err = grpc.logout(request).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    const RECOVERY_AUTH_KEY: [u8; 32] = [7; 32];

    /// Sets up a recovery key for the user behind `token`, whose auth key
    /// is [`RECOVERY_AUTH_KEY`].
    async fn set_recovery_key(grpc: &UsersGrpcService, token: &str) {
        let request = authenticated(
            grpc,
            token,
            SetRecoveryKeyRequest {
                recovery_auth_key: RECOVERY_AUTH_KEY.to_vec(),
                recovery_encrypted_master_key: b"recovery-wrapped-key".to_vec(),
            },
        )
        .await;
        grpc.set_recovery_key(request).await.unwrap();
    }

    /// Drives a full recovery of `username` with `recovery_auth_key`
    /// against `grpc`, setting `new_password`.
    async fn try_recover(
        grpc: &UsersGrpcService,
        username: &str,
        recovery_auth_key: [u8; 32],
        new_password: &str,
    ) -> Result<(StartRecoveryResponse, FinishRecoveryResponse), Status> {
        let mut rng = OsRng;
        let start = ClientRegistration::<FydeCipherSuite>::start(&mut rng, new_password.as_bytes())
            .unwrap();

        let started = grpc
            .start_recovery(Request::new(StartRecoveryRequest {
                username: username.to_string(),
                recovery_auth_key: recovery_auth_key.to_vec(),
                opaque_request: start.message.serialize().to_vec(),
            }))
            .await?
            .into_inner();

        let finish = start
            .state
            .finish(
                &mut rng,
                new_password.as_bytes(),
                RegistrationResponse::deserialize(&started.opaque_response).unwrap(),
                ClientRegistrationFinishParameters::default(),
            )
            .unwrap();

        let finished = grpc
            .finish_recovery(Request::new(FinishRecoveryRequest {
                username: username.to_string(),
                recovery_auth_key: recovery_auth_key.to_vec(),
                opaque_upload: finish.message.serialize().to_vec(),
                encrypted_master_key: b"new-encrypted-master-key".to_vec(),
                device_name: "recovered device".to_string(),
            }))
            .await?
            .into_inner();

        Ok((started, finished))
    }

    #[tokio::test]
    async fn recovery_says_which_session_it_opened() {
        let (grpc, _pool) = grpc_service().await;
        let registered = create_user(&grpc, "alice", "forgotten password", "old device").await;
        set_recovery_key(&grpc, &registered.session_token).await;

        let (_, finished) = try_recover(&grpc, "alice", RECOVERY_AUTH_KEY, "new password")
            .await
            .unwrap();
        let session = grpc
            .sessions
            .fetch_by_token(&finished.session_token)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(finished.session_id, session.id().to_string());
    }

    #[tokio::test]
    async fn recovery_sets_a_new_password_and_logs_every_other_device_out() {
        let (grpc, _pool) = grpc_service().await;
        let registered = create_user(&grpc, "alice", "forgotten password", "old device").await;
        set_recovery_key(&grpc, &registered.session_token).await;

        let (started, finished) = try_recover(&grpc, "alice", RECOVERY_AUTH_KEY, "new password")
            .await
            .unwrap();

        assert_eq!(
            started.recovery_encrypted_master_key,
            b"recovery-wrapped-key"
        );
        assert!(!finished.session_token.is_empty());
        assert!(
            grpc.sessions
                .fetch_by_token(&registered.session_token)
                .await
                .unwrap()
                .is_none()
        );
        let err = try_opaque_login(&grpc, "alice", "forgotten password", "device")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        // The default limits allow a single session, so the new password's login
        // replaces the one recovery opened.
        let response = try_opaque_login_replacing(
            &grpc,
            "alice",
            "new password",
            "device",
            &grpc
                .sessions
                .fetch_by_token(&finished.session_token)
                .await
                .unwrap()
                .unwrap()
                .id()
                .to_string(),
        )
        .await
        .unwrap();
        match response.result {
            Some(finish_login_response::Result::Succeeded(succeeded)) => {
                assert_eq!(succeeded.encrypted_master_key, b"new-encrypted-master-key");
            }
            other => panic!("expected the login to open a session, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn recovery_rejects_the_wrong_recovery_key() {
        let (grpc, _pool) = grpc_service().await;
        let registered = create_user(&grpc, "alice", "password", "device").await;
        set_recovery_key(&grpc, &registered.session_token).await;

        let err = try_recover(&grpc, "alice", [8; 32], "new password")
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn recovery_rejects_a_user_without_a_recovery_key() {
        let (grpc, _pool) = grpc_service().await;
        create_user(&grpc, "alice", "password", "device").await;

        let err = try_recover(&grpc, "alice", RECOVERY_AUTH_KEY, "new password")
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn regenerating_the_recovery_key_revokes_the_previous_one() {
        let (grpc, _pool) = grpc_service().await;
        let registered = create_user(&grpc, "alice", "password", "device").await;
        set_recovery_key(&grpc, &registered.session_token).await;

        let request = authenticated(
            &grpc,
            &registered.session_token,
            SetRecoveryKeyRequest {
                recovery_auth_key: vec![9; 32],
                recovery_encrypted_master_key: b"other-recovery-wrapped-key".to_vec(),
            },
        )
        .await;
        grpc.set_recovery_key(request).await.unwrap();

        let err = try_recover(&grpc, "alice", RECOVERY_AUTH_KEY, "new password")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
        let (started, _) = try_recover(&grpc, "alice", [9; 32], "new password")
            .await
            .unwrap();
        assert_eq!(
            started.recovery_encrypted_master_key,
            b"other-recovery-wrapped-key"
        );
    }

    async fn recovery_key_status(
        grpc: &UsersGrpcService,
        token: &str,
    ) -> GetRecoveryKeyStatusResponse {
        grpc.get_recovery_key_status(
            authenticated(grpc, token, GetRecoveryKeyStatusRequest {}).await,
        )
        .await
        .unwrap()
        .into_inner()
    }

    #[tokio::test]
    async fn the_recovery_key_status_follows_setting_and_deleting_it() {
        let (grpc, _pool) = grpc_service().await;
        let token = create_user(&grpc, "alice", "password", "device")
            .await
            .session_token;
        assert_eq!(
            recovery_key_status(&grpc, &token).await,
            GetRecoveryKeyStatusResponse {
                configured: false,
                created_at: 0,
            }
        );

        set_recovery_key(&grpc, &token).await;
        let configured = recovery_key_status(&grpc, &token).await;
        assert!(configured.configured);
        assert!(configured.created_at > 0);

        grpc.delete_recovery_key(authenticated(&grpc, &token, DeleteRecoveryKeyRequest {}).await)
            .await
            .unwrap();
        assert!(!recovery_key_status(&grpc, &token).await.configured);
        let err = try_recover(&grpc, "alice", RECOVERY_AUTH_KEY, "new password")
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn set_recovery_key_rejects_a_request_without_a_token() {
        let (grpc, _pool) = grpc_service().await;

        let err = grpc
            .set_recovery_key(Request::new(SetRecoveryKeyRequest {
                recovery_auth_key: RECOVERY_AUTH_KEY.to_vec(),
                recovery_encrypted_master_key: b"recovery-wrapped-key".to_vec(),
            }))
            .await
            .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}
