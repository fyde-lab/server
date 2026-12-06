use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use http::{HeaderMap, Request, Response};
use tonic::Status;
use tonic::body::Body;
use tower::{Layer, Service};

use crate::domains::audit::{AuditService, RecordAuditEvent};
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
/// reaches its handler, checks calls to the admin API come from an admin,
/// and records each call to the admin API in the audit trail (see
/// [`crate::domains::audit`]) once it's answered. Wired into the server
/// once, in `lib.rs`'s `serve`, via [`tonic::transport::Server::layer`] —
/// individual `grpc_handler.rs` files never authenticate or authorize a call
/// themselves; an admin handler only names what its call targets
/// ([`audit_target`]).
#[derive(Clone)]
pub struct AuthLayer {
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
    audit: Arc<dyn AuditService>,
}

impl AuthLayer {
    pub fn new(
        sessions: Arc<dyn SessionsService>,
        users: Arc<dyn UsersService>,
        audit: Arc<dyn AuditService>,
    ) -> Self {
        Self {
            sessions,
            users,
            audit,
        }
    }
}

impl<S> Layer<S> for AuthLayer {
    type Service = AuthMiddleware<S>;

    fn layer(&self, inner: S) -> Self::Service {
        AuthMiddleware {
            inner,
            sessions: self.sessions.clone(),
            users: self.users.clone(),
            audit: self.audit.clone(),
        }
    }
}

#[derive(Clone)]
pub struct AuthMiddleware<S> {
    inner: S,
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
    audit: Arc<dyn AuditService>,
}

/// What an admin call targets, filled in by its handler (see
/// [`audit_target`]) and read back by [`AuthMiddleware`] once the call is
/// answered. Shared, since the handler only sees a copy of the request's
/// extensions.
#[derive(Clone, Default)]
pub struct AuditTarget(Arc<Mutex<Option<String>>>);

impl AuditTarget {
    /// `request`'s, for a handler that only knows its target once it has
    /// consumed the request (e.g. the id of what it created). A detached
    /// one, which nothing reads, outside an admin call.
    pub fn of<T>(request: &tonic::Request<T>) -> Self {
        request
            .extensions()
            .get::<AuditTarget>()
            .cloned()
            .unwrap_or_default()
    }

    /// Names what the call targets (a user, script, plan... id).
    pub fn set(&self, target: &str) {
        if let Ok(mut slot) = self.0.lock() {
            *slot = Some(target.to_string());
        }
    }

    fn take(&self) -> Option<String> {
        self.0.lock().ok().and_then(|mut target| target.take())
    }
}

/// Names what an admin call targets (a user, script, plan... id) for its
/// audit event. A no-op outside an admin call.
pub fn audit_target<T>(request: &tonic::Request<T>, target: &str) {
    AuditTarget::of(request).set(target);
}

/// Whether `path` is under one of [`ADMIN_PATH_PREFIXES`].
fn is_admin_path(path: &str) -> bool {
    ADMIN_PATH_PREFIXES
        .iter()
        .any(|prefix| path.starts_with(prefix))
}

/// The gRPC status `response` carries in its headers, as its canonical
/// name (`"NOT_FOUND"`...): a handler's error is answered trailers-only, so
/// its status is there. None there means the call succeeded, its `OK` in
/// the trailers that follow the body (every admin RPC is unary).
fn status_name<B>(response: &Response<B>) -> &'static str {
    let code = response
        .headers()
        .get("grpc-status")
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse::<i32>().ok())
        .map(tonic::Code::from_i32)
        .unwrap_or(tonic::Code::Ok);
    code_name(code)
}

fn code_name(code: tonic::Code) -> &'static str {
    match code {
        tonic::Code::Ok => "OK",
        tonic::Code::Cancelled => "CANCELLED",
        tonic::Code::Unknown => "UNKNOWN",
        tonic::Code::InvalidArgument => "INVALID_ARGUMENT",
        tonic::Code::DeadlineExceeded => "DEADLINE_EXCEEDED",
        tonic::Code::NotFound => "NOT_FOUND",
        tonic::Code::AlreadyExists => "ALREADY_EXISTS",
        tonic::Code::PermissionDenied => "PERMISSION_DENIED",
        tonic::Code::ResourceExhausted => "RESOURCE_EXHAUSTED",
        tonic::Code::FailedPrecondition => "FAILED_PRECONDITION",
        tonic::Code::Aborted => "ABORTED",
        tonic::Code::OutOfRange => "OUT_OF_RANGE",
        tonic::Code::Unimplemented => "UNIMPLEMENTED",
        tonic::Code::Internal => "INTERNAL",
        tonic::Code::Unavailable => "UNAVAILABLE",
        tonic::Code::DataLoss => "DATA_LOSS",
        tonic::Code::Unauthenticated => "UNAUTHENTICATED",
    }
}

/// Records a call to the admin API in the audit trail. A failure is only
/// logged: the call was already answered, and the trail mustn't take the
/// admin API down with it.
async fn record_audit_event(
    audit: &Arc<dyn AuditService>,
    session: &Session,
    path: String,
    target_id: Option<String>,
    status_code: &str,
) {
    let result = audit
        .record(RecordAuditEvent {
            actor_user_id: session.user_id(),
            method: path,
            target_id,
            status_code: status_code.to_string(),
        })
        .await;
    if let Err(err) = result {
        tracing::error!(error = %err, "failed to record an audit event");
    }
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
        let audit = self.audit.clone();
        let mut inner = self.inner.clone();

        Box::pin(async move {
            let path = request.uri().path().to_string();
            match authenticate(&sessions, &path, request.headers()).await {
                Ok(Some(session)) => {
                    logging::record_user_id(session.user_id());
                    let audited = is_admin_path(&path);
                    if let Err(status) = authorize(&users, &path, &session).await {
                        if audited {
                            record_audit_event(
                                &audit,
                                &session,
                                path,
                                None,
                                code_name(status.code()),
                            )
                            .await;
                        }
                        return Ok(status.into_http());
                    }
                    if !audited {
                        request.extensions_mut().insert(session);
                        return inner.call(request).await;
                    }

                    let target = AuditTarget::default();
                    request.extensions_mut().insert(target.clone());
                    request.extensions_mut().insert(session.clone());
                    let response = inner.call(request).await?;
                    record_audit_event(
                        &audit,
                        &session,
                        path,
                        target.take(),
                        status_name(&response),
                    )
                    .await;
                    Ok(response)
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

/// Checks the user behind `session` may call `path`: a user who asked to
/// delete its account (marked deleted, until the purge job erases it) may
/// call nothing, failing with `UNAUTHENTICATED` so its other devices end
/// their session; anyone else may call any RPC, except those under one of
/// [`ADMIN_PATH_PREFIXES`], which fail with `PERMISSION_DENIED` unless the
/// user is a [`Role::Admin`]. The user is read afresh on every call, never
/// cached on the session, so a deletion or an admin's demotion takes effect
/// on its very next call.
async fn authorize(
    users: &Arc<dyn UsersService>,
    path: &str,
    session: &Session,
) -> Result<(), Status> {
    let user_id = session.user_id();
    let user = match users.fetch_by_id(FetchUserById { user_id }).await {
        Ok(Some(user)) if !user.is_deleted() => user,
        // A session's user can only be gone between the purge job's units
        // of work: it's ended like a deleted one's.
        Ok(_) => return Err(Status::unauthenticated("account deleted")),
        Err(err) => {
            tracing::error!(error = %err, %user_id, "failed to authorize request");
            return Err(Status::internal("failed to authorize request"));
        }
    };

    if is_admin_path(path) && user.role() != Role::Admin {
        return Err(Status::permission_denied("admin role required"));
    }
    Ok(())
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
    async fn authorize_ends_a_session_whose_user_is_gone() {
        let session = FakeSession::new().build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Ok(None));
        let users: Arc<dyn UsersService> = Arc::new(users);

        let err = authorize(&users, ADMIN_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }

    #[tokio::test]
    async fn authorize_fails_closed_when_the_user_cant_be_read() {
        let session = FakeSession::new().build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(|_| Err(UsersError::Storage("boom".to_string())));
        let users: Arc<dyn UsersService> = Arc::new(users);

        let err = authorize(&users, PUBLIC_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Internal);
    }

    const PUBLIC_PATH: &str = "/scripts.v1.ScriptsService/ListPublicScripts";

    #[tokio::test]
    async fn authorize_lets_any_user_call_the_public_api() {
        let session = FakeSession::new().build();
        let users = user_with_role(&session, Role::User);

        let result = authorize(&users, PUBLIC_PATH, &session).await;

        assert!(result.is_ok());
    }

    #[test]
    fn only_the_admin_services_are_audited() {
        assert!(is_admin_path("/admin.v1.AdminService/DeleteUser"));
        assert!(is_admin_path("/clients.v1.ClientsService/DeleteClient"));
        assert!(!is_admin_path("/changelog.v1.ChangelogService/RecordEvent"));
    }

    #[test]
    fn a_response_without_a_grpc_status_header_succeeded() {
        let response = Response::new(());

        assert_eq!(status_name(&response), "OK");
    }

    #[test]
    fn a_trailers_only_error_is_named_by_its_code() {
        let mut response = Response::new(());
        response
            .headers_mut()
            .insert("grpc-status", "5".parse().unwrap());

        assert_eq!(status_name(&response), "NOT_FOUND");
    }

    #[test]
    fn a_handler_names_its_target_through_the_requests_extensions() {
        let target = AuditTarget::default();
        let mut request = tonic::Request::new(());
        request.extensions_mut().insert(target.clone());

        audit_target(&request, "some-id");

        assert_eq!(target.take().as_deref(), Some("some-id"));
        assert_eq!(target.take(), None);
    }

    #[test]
    fn naming_a_target_outside_an_admin_call_does_nothing() {
        audit_target(&tonic::Request::new(()), "some-id");
    }

    #[tokio::test]
    async fn authorize_ends_the_sessions_of_a_user_marked_deleted() {
        let session = FakeSession::new().build();
        let user = FakeUser::new()
            .with_id(session.user_id())
            .with_deleted_at(std::time::UNIX_EPOCH)
            .build();
        let mut users = MockUsersService::new();
        users
            .expect_fetch_by_id()
            .times(1)
            .return_once(move |_| Ok(Some(user)));
        let users: Arc<dyn UsersService> = Arc::new(users);

        let err = authorize(&users, PUBLIC_PATH, &session).await.unwrap_err();

        assert_eq!(err.code(), tonic::Code::Unauthenticated);
    }
}
