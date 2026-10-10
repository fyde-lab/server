use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{HeaderMap, Request, Response};
use tonic::Status;
use tonic::body::Body;
use tower::{Layer, Service};

use crate::domains::sessions::{Session, SessionsService};
use crate::tools::logging;

/// gRPC method paths exempt from authentication: the four OPAQUE
/// registration/login steps are how a caller establishes a session in the
/// first place, so requiring one first would be circular, and the standard
/// gRPC health checking protocol (`grpc.health.v1.Health`, served by
/// `domains::status`) must be reachable before a session exists at all, to
/// let a caller test reachability up front. Every other RPC, in every
/// domain, must authenticate.
const UNAUTHENTICATED_PATHS: [&str; 6] = [
    "/users.v1.UsersService/StartRegistration",
    "/users.v1.UsersService/FinishRegistration",
    "/users.v1.UsersService/StartLogin",
    "/users.v1.UsersService/FinishLogin",
    "/grpc.health.v1.Health/Check",
    "/grpc.health.v1.Health/Watch",
];

/// Authenticates every gRPC call against an active session before it
/// reaches its handler. Wired into the server once, in `lib.rs`'s `serve`, via
/// [`tonic::transport::Server::layer`] — individual `grpc_handler.rs` files
/// never authenticate a call themselves.
#[derive(Clone)]
pub struct AuthLayer {
    sessions: Arc<dyn SessionsService>,
}

impl AuthLayer {
    pub fn new(sessions: Arc<dyn SessionsService>) -> Self {
        Self { sessions }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            sessions: self.sessions.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    sessions: Arc<dyn SessionsService>,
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
        let mut inner = self.inner.clone();

        Box::pin(async move {
            match authenticate(&sessions, request.uri().path(), request.headers()).await {
                Ok(Some(session)) => {
                    logging::record_user_id(session.user_id());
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
/// session.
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
            Err(Status::internal("failed to authenticate request"))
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
    use crate::domains::sessions::{FakeSession, MockSessionsService};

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
}
