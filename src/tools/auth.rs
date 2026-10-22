use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{HeaderMap, Request, Response};
use tonic::Status;
use tonic::body::Body;
use tower::{Layer, Service};

use crate::domains::sessions::{Session, SessionsService};
use crate::domains::users::{FetchUserById, Role, UsersService};
use crate::domains::{admin, clients};
use crate::tools::logging;

/// gRPC method paths exempt from authentication: the four OPAQUE
/// registration/login steps, and the two account recovery steps (for a user
/// who forgot their password, so can't log in), are how a caller
/// establishes a session in the first place, so requiring one first would
/// be circular, and the standard
/// gRPC health checking protocol (`grpc.health.v1.Health`, served by
/// `domains::status`) must be reachable before a session exists at all, to
/// let a caller test reachability up front. Every other RPC, in every
/// domain, must authenticate.
const UNAUTHENTICATED_PATHS: [&str; 8] = [
    "/users.v1.UsersService/StartRegistration",
    "/users.v1.UsersService/FinishRegistration",
    "/users.v1.UsersService/StartLogin",
    "/users.v1.UsersService/FinishLogin",
    "/users.v1.UsersService/StartRecovery",
    "/users.v1.UsersService/FinishRecovery",
    "/grpc.health.v1.Health/Check",
    "/grpc.health.v1.Health/Watch",
];

/// gRPC method path prefixes reserved for admins: on top of an active
/// session, every RPC under one requires the session's user to be a
/// [`Role::Admin`]. Each admin-only API lives in its own service, apart
/// from the public ones, precisely so this can be a single prefix check per
/// service that also covers any RPC added to it later.
const ADMIN_PATH_PREFIXES: [&str; 2] = [admin::PATH_PREFIX, clients::PATH_PREFIX];

/// Authenticates every gRPC call against an active session before it
/// reaches its handler, and checks calls to the admin API come from an
/// admin. Wired into the server once, in `lib.rs`'s `serve`, via
/// [`tonic::transport::Server::layer`] — individual `grpc_handler.rs` files
/// never authenticate or authorize a call themselves.
#[derive(Clone)]
pub struct AuthLayer {
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
}

impl AuthLayer {
    pub fn new(sessions: Arc<dyn SessionsService>, users: Arc<dyn UsersService>) -> Self {
        Self { sessions, users }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            sessions: self.sessions.clone(),
            users: self.users.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
}

impl<S> Service<Request<Body>> for AuthMiddleware<S>
where
    S: Service<Request<Body>, Response = Response<Body>, Error = std::convert::Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send + 'static,
{
    type Response = Response<Body>;
    type Error = std::convert::Infallible;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, mut request: Request<Body>) -> Self::Future {
        let sessions = self.sessions.clone();
        let users = self.users.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let path = request.uri().path();
            match authenticate(&sessions, path, request.headers()).await {
                Ok(Some(session)) => {
                    logging::record_user_id(session.user_id());
                    if let Err(status) = authorize(&users, path, &session).await {
                        return Ok(status.into_http());
                    }
                    request.extensions_mut().insert(session);
                    inner.call(request).await
                }
                Ok(None) => inner.call(request).await,
                Err(status) => Ok(status.into_http()),
            }
        })
    }
}

/// Authenticates a call to `path` against an active session identified by
/// the bearer token carried in `headers`' `authorization` entry, failing
/// with `UNAUTHENTICATED` if it's missing, malformed, or doesn't match a
/// session — or if the session can't be looked up at all: a client told
/// `UNAUTHENTICATED` ends its session locally (logs out) rather than
/// retrying against a server that can't vouch for it.
///
/// This is where the login/register exception lives: `path` is checked
/// against [`UNAUTHENTICATED_PATHS`] first, and only RPCs outside that list
/// go on to require a valid token. Returns the authenticated [`Session`] so
/// [`AuthMiddleware::call`] can stash it in the request's extensions for
/// handlers to read (see [`session`]); exempt paths return `None`.
async fn authenticate(
    sessions: &Arc<dyn SessionsService>,
    path: &str,
    headers: &HeaderMap,
) -> Result<Option<Session>, Status> {
    if UNAUTHENTICATED_PATHS.contains(&path) {
        return Ok(None);
    }

    let token = header_bearer_token(headers)?;

    match sessions.fetch_by_token(token).await {
        Ok(Some(session)) => Ok(Some(session)),
        Ok(None) => Err(Status::unauthenticated("invalid authorization token")),
        Err(err) => {
            tracing::error!(error = %err, "failed to authenticate request");
            Err(Status::unauthenticated("failed to authenticate request"))
        }
    }
}

/// Checks the user behind `session` may call `path`: anyone with a session
/// may call any RPC, except those under one of [`ADMIN_PATH_PREFIXES`],
/// which fail with `PERMISSION_DENIED` unless the user is a
/// [`Role::Admin`]. The role is read afresh on every call, never cached on
/// the session, so demoting an admin takes effect on its very next call.
async fn authorize(
    users: &Arc<dyn UsersService>,
    path: &str,
    session: &Session,
) -> Result<(), Status> {
    if !ADMIN_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
    {
        return Ok(());
    }

    let user_id = session.user_id();
    match users.fetch_by_id(FetchUserById { user_id }).await {
        Ok(Some(user)) if user.role() == Role::Admin => Ok(()),
        // A session whose user is gone can't be an admin's either.
        Ok(_) => Err(Status::permission_denied("admin role required")),
        Err(err) => {
            tracing::error!(error = %err, %user_id, "failed to authorize request");
            Err(Status::internal("failed to authorize request"))
        }
    }
}

fn header_bearer_token(headers: &HeaderMap) -> Result<&str, Status> {
    headers
        .get("authorization")
        .ok_or_else(|| Status::unauthenticated("missing authorization token"))?
        .to_str()
        .map_err(|_| Status::unauthenticated("malformed authorization token"))?
        .strip_prefix("Bearer ")
        .ok_or_else(|| Status::unauthenticated("malformed authorization token"))
}

/// Retrieves the [`Session`] [`AuthMiddleware`] authenticated `request`
/// against, failing with `UNAUTHENTICATED` if it's missing — which only
/// happens for a handler on one of [`UNAUTHENTICATED_PATHS`], since every
/// other RPC is guaranteed a session by the time it runs.
pub fn session<T>(request: &tonic::Request<T>) -> Result<&Session, Status> {
    request
        .extensions()
        .get::<Session>()
        .ok_or_else(|| Status::unauthenticated("missing authorization token"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domains::sessions::{FakeSession, MockSessionsService, SessionsError};
    use crate::domains::users::{FakeUser, MockUsersService, UsersError};

    fn headers_with_token(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn authenticate_accepts_a_request_with_a_valid_token() {
        let session = FakeSession::new().with_token("valid-token").build();
        let mut sessions = MockSessionsService::new();
        sessions
            .expect_fetch_by_token()
            .withf(|token| token == "valid-token")
            .returning({
                let session = session.clone();
                move |_| Ok(Some(session.clone()))
            });
        let sessions: Arc<dyn SessionsService> = Arc::new(sessions);

        let result = authenticate(
            &sessions,
            "/changelog.v1.ChangelogService/RecordEvent",
            &headers_with_token("valid-token"),
        )
        .await;

        assert_eq!(result.unwrap(), Some(session));
    }

    #[tokio::test]
    async fn authenticate_rejects_a_request_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let err = authenticate(
            &sessions,
            "/changelog.v1.ChangelogService/RecordEvent",
            &HeaderMap::new(),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn authenticate_rejects_a_request_with_an_unknown_token() {
        let mut sessions = MockSessionsService::new();
        sessions.expect_fetch_by_token().returning(|_| Ok(None));
        let sessions: Arc<dyn SessionsService> = Arc::new(sessions);

        let err = authenticate(
            &sessions,
            "/changelog.v1.ChangelogService/RecordEvent",
            &headers_with_token("unknown-token"),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn authenticate_rejects_a_request_whose_session_cant_be_looked_up() {
        let mut sessions = MockSessionsService::new();
        sessions
            .expect_fetch_by_token()
            .returning(|_| Err(SessionsError::Storage("boom".to_string())));
        let sessions: Arc<dyn SessionsService> = Arc::new(sessions);

        let err = authenticate(
            &sessions,
            "/changelog.v1.ChangelogService/RecordEvent",
            &headers_with_token("a-token"),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn authenticate_exempts_start_registration_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/StartRegistration",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_exempts_finish_registration_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/FinishRegistration",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_exempts_start_login_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/StartLogin",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_exempts_finish_login_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/FinishLogin",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_exempts_start_recovery_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/StartRecovery",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_exempts_finish_recovery_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(
            &sessions,
            "/users.v1.UsersService/FinishRecovery",
            &HeaderMap::new(),
        )
        .await;

        assert_eq!(result.unwrap(), None);
    }

    #[tokio::test]
    async fn authenticate_requires_a_token_to_set_a_recovery_key() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let err = authenticate(
            &sessions,
            "/users.v1.UsersService/SetRecoveryKey",
            &HeaderMap::new(),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    const ADMIN_PATH: &str = "/admin.v1.AdminService/ListUsers";

    /// A users mock resolving `session`'s user to one with `role`.
    fn user_with_role(session: &Session, role: Role) -> Arc<dyn UsersService> {
        let user = FakeUser::new()
            .with_id(session.user_id())
            .with_role(role)
            .build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .withf({
                let user_id = session.user_id();
                move |input| input.user_id == user_id
            })
            .times(1)
            .return_once(move |_| Ok(Some(user)));
        Arc::new(users)
    }

    #[tokio::test]
    async fn authorize_lets_an_admin_call_the_admin_api() {
        let session = FakeSession::new().build();
        let users = user_with_role(&session, Role::Admin);

        let result = authorize(&users, ADMIN_PATH, &session).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn authorize_denies_a_non_admin_the_admin_api() {
        let session = FakeSession::new().build();
        let users = user_with_role(&session, Role::User);

        let err = authorize(&users, ADMIN_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn authorize_denies_the_admin_api_to_a_session_whose_user_is_gone() {
        let session = FakeSession::new().build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        let users: Arc<dyn UsersService> = Arc::new(users);

        let err = authorize(&users, ADMIN_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::PermissionDenied);
    }

    #[tokio::test]
    async fn authorize_fails_closed_when_the_role_cant_be_read() {
        let session = FakeSession::new().build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Err(UsersError::Storage("boom".to_string())));
        let users: Arc<dyn UsersService> = Arc::new(users);

        let err = authorize(&users, ADMIN_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Internal);
    }

    #[tokio::test]
    async fn authorize_lets_any_session_call_the_public_api_without_reading_its_role() {
        let session = FakeSession::new().build();
        // No `expect_fetch_by_id()`: the role must not even be read.
        let users: Arc<dyn UsersService> = Arc::new(MockUsersService::new());

        let result = authorize(
            &users,
            "/scripts.v1.ScriptsService/ListPublicScripts",
            &session,
        )
        .await;

        assert!(result.is_ok());
    }
}
