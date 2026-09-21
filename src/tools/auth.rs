use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use http::{HeaderMap, Request, Response};
use tonic::Status;
use tonic::body::Body;
use tower::{Layer, Service};

use crate::services::sessions::SessionsService;

/// gRPC method paths exempt from authentication: `create_user` and `login`
/// are how a caller establishes a session in the first place, so requiring
/// one first would be circular. Every other RPC, in every domain, must
/// authenticate.
const UNAUTHENTICATED_PATHS: [&str; 2] = ["/users.Users/CreateUser", "/users.Users/Login"];

/// Authenticates every gRPC call against an active session before it
/// reaches its handler. Wired into the server once, in `main.rs`, via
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

    fn call(&mut self, request: Request<Body>) -> Self::Future {
        let sessions = self.sessions.clone();
        // Standard tower "clone and swap" pattern: `self.inner` may not be
        // ready yet, so the actual call is made on a freshly cloned handle
        // rather than risking a `poll_ready`-less call on `self.inner`.
        let mut inner = self.inner.clone();
        std::mem::swap(&mut self.inner, &mut inner);

        Box::pin(async move {
            match authenticate(&sessions, request.uri().path(), request.headers()).await {
                Ok(()) => inner.call(request).await,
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
/// go on to require a valid token.
async fn authenticate(
    sessions: &Arc<dyn SessionsService>,
    path: &str,
    headers: &HeaderMap,
) -> Result<(), Status> {
    if UNAUTHENTICATED_PATHS.contains(&path) {
        return Ok(());
    }

    let token = header_bearer_token(headers)?;

    match sessions.fetch_by_token(token).await {
        Ok(Some(_)) => Ok(()),
        Ok(None) => Err(Status::unauthenticated("invalid authorization token")),
        Err(err) => {
            tracing::error!("failed to authenticate request: {err}");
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

/// Extracts the bearer token carried by `request`'s `authorization`
/// metadata, failing with `UNAUTHENTICATED` if it's missing or malformed.
///
/// Unlike [`authenticate`], this doesn't check the token against a session:
/// by the time a handler runs, [`AuthMiddleware`] has already done that (or
/// the RPC is exempt). It's for handlers, like `Users::logout`, that need
/// the token's value itself rather than just proof it's valid.
pub fn bearer_token<T>(request: &tonic::Request<T>) -> Result<&str, Status> {
    request
        .metadata()
        .get("authorization")
        .ok_or_else(|| Status::unauthenticated("missing authorization token"))?
        .to_str()
        .map_err(|_| Status::unauthenticated("malformed authorization token"))?
        .strip_prefix("Bearer ")
        .ok_or_else(|| Status::unauthenticated("malformed authorization token"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::sessions::{FakeSession, MockSessionsService};

    fn headers_with_token(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
        headers
    }

    #[tokio::test]
    async fn authenticate_accepts_a_request_with_a_valid_token() {
        let mut sessions = MockSessionsService::new();
        sessions
            .expect_fetch_by_token()
            .withf(|token| token == "valid-token")
            .returning(|_| Ok(Some(FakeSession::new().build())));
        let sessions: Arc<dyn SessionsService> = Arc::new(sessions);

        let result = authenticate(
            &sessions,
            "/changelog.Changelog/RecordEvent",
            &headers_with_token("valid-token"),
        )
        .await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn authenticate_rejects_a_request_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let err = authenticate(
            &sessions,
            "/changelog.Changelog/RecordEvent",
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
            "/changelog.Changelog/RecordEvent",
            &headers_with_token("unknown-token"),
        )
        .await
        .unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn authenticate_exempts_create_user_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(&sessions, "/users.Users/CreateUser", &HeaderMap::new()).await;

        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn authenticate_exempts_login_without_a_token() {
        let sessions: Arc<dyn SessionsService> = Arc::new(MockSessionsService::new());

        let result = authenticate(&sessions, "/users.Users/Login", &HeaderMap::new()).await;

        assert!(result.is_ok());
    }
}
