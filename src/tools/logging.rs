//! Process-wide logging: the `tracing` subscriber `main.rs` installs once at
//! startup ([`init`]), and the per-RPC callbacks `serve` hands to
//! `tower_http`'s `TraceLayer` so every gRPC call is logged exactly once,
//! when it finishes, at a level matching its status code — except health
//! checks (see [`UNLOGGED_PATH_PREFIX`]), which aren't logged at all.

use std::env::VarError;
use std::io::IsTerminal;
use std::time::Duration;

use http::{HeaderMap, Request, Response};
use tonic::{Code, Status};
use tower_http::classify::GrpcFailureClass;
use tracing::Span;
use tracing::field::{Empty, display};
use tracing_subscriber::EnvFilter;
use tracing_subscriber::filter::LevelFilter;
use uuid::Uuid;

/// Selects the output format: `text` (the default, human-readable, colored
/// only when stdout is a terminal) or `json` (one object per line, for log
/// collectors).
const FORMAT_ENV: &str = "LOG_FORMAT";

/// The gRPC health checking service (`domains::status`), polled by load
/// balancers and orchestrators often enough to drown every other line.
/// [`make_span`] gives its calls no span, which every other callback here
/// takes as a cue to log nothing.
const UNLOGGED_PATH_PREFIX: &str = "/grpc.health.v1.Health/";

/// Installs the global `tracing` subscriber, writing to stdout. Verbosity
/// comes from `RUST_LOG` (standard `EnvFilter` directives, defaulting to
/// `info`), the format from [`FORMAT_ENV`]. An invalid value in either fails
/// startup rather than silently logging less than was asked for.
pub fn init() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let filter = EnvFilter::builder()
        .with_default_directive(LevelFilter::INFO.into())
        .from_env()
        .map_err(|err| format!("failed to parse {}: {err}", EnvFilter::DEFAULT_ENV))?;

    let format = match std::env::var(FORMAT_ENV) {
        Ok(format) => format,
        Err(VarError::NotPresent) => String::new(),
        Err(err) => return Err(format!("failed to read {FORMAT_ENV}: {err}").into()),
    };

    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    let installed = match format.as_str() {
        "" | "text" => builder.with_ansi(use_colors()).try_init(),
        "json" => builder
            .json()
            .flatten_event(true)
            .with_span_list(false)
            .try_init(),
        other => {
            return Err(
                format!("invalid {FORMAT_ENV} {other:?}: expected \"text\" or \"json\"").into(),
            );
        }
    };

    installed.map_err(|err| format!("failed to install the logging subscriber: {err}").into())
}

/// Colors only on an interactive terminal (so `docker logs` and files never
/// get escape codes), and never when `NO_COLOR` is set (<https://no-color.org>).
fn use_colors() -> bool {
    std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
}

/// Opens the span every log line emitted while serving one RPC is nested
/// under — including the handlers' own error logs, since `TraceLayer` polls
/// the whole call, response body included, inside it.
///
/// Never records request headers: `authorization` carries the session token.
/// `user_id` is filled in by `tools::auth` once the session is resolved, and
/// `latency_ms` by [`on_response`].
///
/// Returns [`Span::none`] for a call under [`UNLOGGED_PATH_PREFIX`]: distinct
/// from a span `RUST_LOG` filtered out, which is merely disabled, so the
/// other callbacks still log a filtered-out call's outcome at a higher level.
pub fn make_span<B>(request: &Request<B>) -> Span {
    if request.uri().path().starts_with(UNLOGGED_PATH_PREFIX) {
        return Span::none();
    }

    tracing::info_span!(
        "rpc",
        id = %Uuid::new_v4(),
        method = %request.uri().path(),
        user_id = Empty,
        latency_ms = Empty,
    )
}

/// Records the time the handler took to produce the response headers. A
/// Trailers-Only response (how tonic sends every error from a unary call)
/// already carries its final status here; any other response carries it in
/// its trailers, logged by [`on_eos`] once the body is fully sent.
pub fn on_response<B>(response: &Response<B>, latency: Duration, span: &Span) {
    if span.is_none() {
        return;
    }

    span.record("latency_ms", millis(latency));

    if let Some(status) = Status::from_header_map(response.headers()) {
        log_finished(&status, Duration::ZERO);
    }
}

/// Logs the final status of a response whose body was sent in full.
/// `stream_duration` is the time since the headers were sent: close to zero
/// for a unary call, the stream's lifetime for a streaming one. A stream the
/// client drops before it ends (e.g. a disconnecting `ConsumeSince` live
/// tail) never reaches here, so it gets no finishing line.
pub fn on_eos(trailers: Option<&HeaderMap>, stream_duration: Duration, span: &Span) {
    if span.is_none() {
        return;
    }

    let status = trailers
        .and_then(Status::from_header_map)
        .unwrap_or_else(|| Status::unknown("response ended without a grpc-status trailer"));

    log_finished(&status, stream_duration);
}

/// Only logs transport/body errors: a non-`Ok` status is also reported here
/// by `TraceLayer`'s classifier, but [`on_response`]/[`on_eos`] already log
/// it, at a level matching its code.
pub fn on_failure(failure: GrpcFailureClass, latency: Duration, span: &Span) {
    if span.is_none() {
        return;
    }

    if let GrpcFailureClass::Error(error) = failure {
        tracing::error!(error, latency_ms = millis(latency), "rpc failed");
    }
}

fn log_finished(status: &Status, stream_duration: Duration) {
    macro_rules! finished {
        ($level:ident) => {
            tracing::$level!(
                grpc.code = ?status.code(),
                grpc.message = status.message(),
                stream_ms = millis(stream_duration),
                "rpc finished"
            )
        };
    }

    match severity(status.code()) {
        Severity::Info => finished!(info),
        Severity::Warn => finished!(warn),
        Severity::Error => finished!(error),
    }
}

/// As a `u64` rather than `Duration::as_millis`'s `u128`, which the JSON
/// formatter would otherwise write out as a string.
fn millis(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

#[derive(Debug, PartialEq, Eq)]
enum Severity {
    Info,
    Warn,
    Error,
}

/// Mirrors go-grpc-middleware's `DefaultServerCodeToLevel`: a caller's own
/// mistake is routine (`Info`), a refusal or contention worth noticing is
/// `Warn`, and only a server-side fault is an `Error`.
fn severity(code: Code) -> Severity {
    match code {
        Code::Ok
        | Code::Cancelled
        | Code::InvalidArgument
        | Code::NotFound
        | Code::AlreadyExists
        | Code::Unauthenticated => Severity::Info,
        Code::DeadlineExceeded
        | Code::PermissionDenied
        | Code::ResourceExhausted
        | Code::FailedPrecondition
        | Code::Aborted
        | Code::OutOfRange => Severity::Warn,
        Code::Unknown
        | Code::Unimplemented
        | Code::Internal
        | Code::Unavailable
        | Code::DataLoss => Severity::Error,
    }
}

/// Attaches the authenticated caller to the current RPC's span (see
/// [`make_span`]), so every later line logged for that call carries it.
pub fn record_user_id(user_id: Uuid) {
    Span::current().record("user_id", display(user_id));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(path: &str) -> Request<()> {
        Request::builder().uri(path).body(()).unwrap()
    }

    #[test]
    fn health_checks_get_no_span() {
        assert!(make_span(&request("/grpc.health.v1.Health/Check")).is_none());
        assert!(make_span(&request("/grpc.health.v1.Health/Watch")).is_none());
    }

    #[test]
    fn other_rpcs_get_a_span() {
        assert!(!make_span(&request("/users.v1.UsersService/StartLogin")).is_none());
    }

    #[test]
    fn client_mistakes_are_routine() {
        assert_eq!(severity(Code::Ok), Severity::Info);
        assert_eq!(severity(Code::InvalidArgument), Severity::Info);
        assert_eq!(severity(Code::Unauthenticated), Severity::Info);
    }

    #[test]
    fn refusals_are_warnings() {
        assert_eq!(severity(Code::ResourceExhausted), Severity::Warn);
        assert_eq!(severity(Code::PermissionDenied), Severity::Warn);
    }

    #[test]
    fn server_faults_are_errors() {
        assert_eq!(severity(Code::Internal), Severity::Error);
        assert_eq!(severity(Code::Unknown), Severity::Error);
        assert_eq!(severity(Code::DataLoss), Severity::Error);
    }
}
