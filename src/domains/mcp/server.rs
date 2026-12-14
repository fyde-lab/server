//! Serves [`AdminTools`] over MCP's streamable HTTP transport, at
//! [`MCP_PATH`], behind [`require_admin`].

use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use rmcp::transport::streamable_http_server::session::never::NeverSessionManager;
use rmcp::transport::streamable_http_server::{StreamableHttpServerConfig, StreamableHttpService};
use tokio::net::TcpListener;
use tower::limit::GlobalConcurrencyLimitLayer;
use tower_http::timeout::TimeoutLayer;
use tower_http::trace::TraceLayer;
use tracing::Span;
use tracing::field::Empty;
use uuid::Uuid;

use super::handler::AdminTools;
use crate::domains::sessions::SessionsService;
use crate::domains::users::{FetchUserById, Role, UsersService};
use crate::tools::logging;

/// Where the MCP endpoint lives, e.g. `http://127.0.0.1:40052/mcp`.
pub const MCP_PATH: &str = "/mcp";

/// The largest request body accepted: a script's source is up to 1 MiB and
/// an icon 1 MiB, inflated by JSON escaping and base64.
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;

/// How long a request may take to produce its response. Every tool is a
/// quick unary call, nothing streams.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// How many requests are handled at once, across every connection: the
/// admins using this are a handful, so it's a ceiling against a runaway
/// client rather than a throughput knob.
const MAX_CONCURRENT_REQUESTS: usize = 64;

/// What [`require_admin`] needs to resolve a bearer token into an admin.
#[derive(Clone)]
struct AdminGate {
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
}

/// Builds the MCP app: [`AdminTools`] at [`MCP_PATH`], every request to it
/// authenticated as an admin first.
pub fn router(
    tools: AdminTools,
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
) -> Router {
    // Stateless, JSON responses: every tool is a plain request/response, so
    // there's no MCP session to keep, nor to hijack — each request is
    // authenticated on its own.
    //
    // `Host` isn't restricted: rmcp's loopback-only default guards a local,
    // unauthenticated server against DNS rebinding, and this one is
    // deployed behind real hostnames and needs a bearer token a rebinding
    // page can't get. Any `Origin` is refused instead: a browser has no
    // business calling this, so a page can never drive it, even with a
    // token in hand.
    let config = StreamableHttpServerConfig::default()
        .with_legacy_session_mode(false)
        .with_json_response(true)
        .with_sse_keep_alive(None)
        .disable_allowed_hosts()
        .enforce_origin_validation()
        .with_max_request_body_bytes(MAX_REQUEST_BODY_BYTES);
    let service = StreamableHttpService::new(
        move || Ok(tools.clone()),
        Arc::new(NeverSessionManager::default()),
        config,
    );

    Router::new()
        .route_service(MCP_PATH, service)
        .route_layer(middleware::from_fn_with_state(
            AdminGate { sessions, users },
            require_admin,
        ))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .layer(GlobalConcurrencyLimitLayer::new(MAX_CONCURRENT_REQUESTS))
        // Outermost, so a request `require_admin` rejects is still logged.
        .layer(
            TraceLayer::new_for_http()
                .make_span_with(make_span)
                .on_request(())
                .on_response(on_response)
                .on_failure(()),
        )
}

/// Serves [`router`] on `listener` until the process stops or the listener
/// fails.
pub async fn serve(
    listener: TcpListener,
    tools: AdminTools,
    sessions: Arc<dyn SessionsService>,
    users: Arc<dyn UsersService>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    axum::serve(listener, router(tools, sessions, users))
        .await
        .map_err(|err| format!("MCP server failed: {err}").into())
}

/// The span every log line of one HTTP request is nested under. Never
/// records request headers: `authorization` carries the session token.
fn make_span(request: &Request) -> Span {
    tracing::info_span!(
        "mcp",
        id = %Uuid::new_v4(),
        method = %request.method(),
        path = %request.uri().path(),
        user_id = Empty,
        latency_ms = Empty,
    )
}

fn on_response(response: &Response, latency: Duration, span: &Span) {
    let latency_ms = u64::try_from(latency.as_millis()).unwrap_or(u64::MAX);
    span.record("latency_ms", latency_ms);
    let status = response.status().as_u16();
    if response.status().is_server_error() {
        tracing::error!(status, "mcp request finished");
    } else if matches!(
        response.status(),
        StatusCode::FORBIDDEN | StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
    ) {
        tracing::warn!(status, "mcp request finished");
    } else {
        tracing::info!(status, "mcp request finished");
    }
}

/// The token of an `authorization: Bearer <token>` header, the scheme
/// matched ignoring case (RFC 9110). `None` without one.
fn bearer_token(headers: &HeaderMap) -> Option<&str> {
    let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    let token = token.trim();
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then_some(token)
}

fn unauthorized() -> Response {
    (
        StatusCode::UNAUTHORIZED,
        [(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"fyde-admin\""),
        )],
        "a valid admin session token is required: authorization: Bearer <token>",
    )
        .into_response()
}

/// Lets a request through only with the bearer token of an open session
/// whose user is an admin, re-reading the user's role on every request (a
/// demoted admin loses access on its very next one) — the same rule
/// `tools::auth` enforces on the gRPC admin services. The session is then
/// attached to the request, for tools acting as its user.
async fn require_admin(
    State(gate): State<AdminGate>,
    mut request: Request,
    next: Next,
) -> Response {
    let Some(token) = bearer_token(request.headers()) else {
        return unauthorized();
    };

    let session = match gate.sessions.fetch_by_token(token).await {
        Ok(Some(session)) => session,
        Ok(None) => return unauthorized(),
        Err(err) => {
            tracing::error!(error = %err, "failed to authenticate an MCP request");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    logging::record_user_id(session.user_id());

    let user = match gate
        .users
        .fetch_by_id(FetchUserById {
            user_id: session.user_id(),
        })
        .await
    {
        Ok(Some(user)) => user,
        Ok(None) => return unauthorized(),
        Err(err) => {
            tracing::error!(error = %err, "failed to fetch the user of an MCP request");
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    };
    if user.role() != Role::Admin {
        return (StatusCode::FORBIDDEN, "admin only").into_response();
    }

    request.extensions_mut().insert(session);
    next.run(request).await
}

/// End-to-end: a real server — every real service and Postgres storage —
/// wired exactly as `lib.rs` does, driven over HTTP by rmcp's own MCP client
/// (raw HTTP where the point is what a non-client gets), with fixture users,
/// sessions and reports inserted straight into its database.
#[cfg(test)]
mod tests {
    use super::*;
    use crate::tools::postgres::TestDatabase;
    use rmcp::ServiceExt;
    use rmcp::model::{CallToolRequestParams, CallToolResult};
    use rmcp::service::RunningService;
    use rmcp::transport::StreamableHttpClientTransport;
    use rmcp::transport::streamable_http_client::StreamableHttpClientTransportConfig;
    use serde_json::{Value, json};
    use sqlx::PgPool;

    /// Starts a server with its MCP endpoint, returning that endpoint's URL.
    async fn start_server() -> (String, TestDatabase) {
        // rmcp's client and reqwest use rustls, built without a default
        // provider here (fyde-sdk picks `ring` and installs it the same way).
        #[allow(
            deprecated,
            reason = "fyde-sdk's rustls runs on ring (see ../sdk/CLAUDE.md); keep the tests on the same provider"
        )]
        let _ = rustls::crypto::ring::default_provider().install_default();
        let database = TestDatabase::create().await.unwrap();
        let grpc = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}{MCP_PATH}", mcp.local_addr().unwrap());
        let pool = database.pool().clone();
        // Admins are inserted directly: none is made by registering.
        tokio::spawn(async move {
            crate::serve_with_limits(
                grpc,
                Some(mcp),
                pool,
                crate::domains::users::AdminBootstrap::Nobody,
                crate::ServerLimits::default(),
            )
            .await
            .unwrap()
        });
        (url, database)
    }

    /// Inserts a user with `role` (and its own account), plus a session for
    /// it, returning the user's id and the session's token.
    async fn insert_user(pool: &PgPool, username: &str, role: &str) -> (Uuid, String) {
        let user_id = Uuid::now_v7();
        crate::testing::insert_fixture_account(pool, user_id).await;
        sqlx::query(
            "INSERT INTO users (id, username, opaque_record, created_at, account_id, role, total_size, language) \
             VALUES ($1, $2, $3, 1700000000, $1, $4, 0, 'en')",
        )
        .bind(user_id)
        .bind(username)
        .bind(vec![1u8, 2, 3])
        .bind(role)
        .execute(pool)
        .await
        .unwrap();

        let token = format!("token-{username}");
        sqlx::query(
            "INSERT INTO sessions (id, user_id, name, token_digest, created_at) VALUES ($1, $2, 'laptop', $3, 1700000000)",
        )
        .bind(Uuid::now_v7())
        .bind(user_id)
        .bind(crate::domains::sessions::token_digest(&token))
        .execute(pool)
        .await
        .unwrap();

        (user_id, token)
    }

    /// Inserts a report of a run of `script_id`, uploaded at `created_at`.
    async fn insert_report(pool: &PgPool, script_id: Uuid, report: Value, created_at: i64) -> Uuid {
        let id = Uuid::now_v7();
        sqlx::query(
            "INSERT INTO reports (id, report, user_note, device_type, client_id, script_id, script_version, duration_ms, created_at, run_id) \
             VALUES ($1, $2, 'it broke', 'android', 'fyde-android', $3, 4, 1500, $4, $5)",
        )
        .bind(id)
        .bind(report.to_string())
        .bind(script_id)
        .bind(created_at)
        .bind(Uuid::now_v7())
        .execute(pool)
        .await
        .unwrap();
        id
    }

    async fn connect(url: &str, token: &str) -> RunningService<rmcp::RoleClient, ()> {
        let transport = StreamableHttpClientTransport::from_config(
            StreamableHttpClientTransportConfig::with_uri(url.to_string()).auth_header(token),
        );
        ().serve(transport).await.unwrap()
    }

    async fn call(
        client: &RunningService<rmcp::RoleClient, ()>,
        tool: &'static str,
        arguments: Value,
    ) -> CallToolResult {
        let Value::Object(arguments) = arguments else {
            panic!("arguments must be an object");
        };
        client
            .call_tool(CallToolRequestParams::new(tool).with_arguments(arguments))
            .await
            .unwrap()
    }

    /// The structured output of a call that succeeded.
    fn output(result: CallToolResult) -> Value {
        assert_eq!(result.is_error, Some(false), "{result:?}");
        result.structured_content.expect("no structured content")
    }

    /// The message of a call that failed.
    fn error_message(result: CallToolResult) -> String {
        assert_eq!(result.is_error, Some(true), "{result:?}");
        result.content[0].as_text().unwrap().text.clone()
    }

    async fn post_initialize(url: &str, extra: &[(&str, &str)]) -> reqwest::Response {
        let mut request = reqwest::Client::new()
            .post(url)
            .header("accept", "application/json, text/event-stream")
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" },
                },
            }));
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        request.send().await.unwrap()
    }

    #[tokio::test]
    async fn a_request_without_a_session_is_unauthorized() {
        let (url, _database) = start_server().await;

        for extra in [&[][..], &[("authorization", "Bearer unknown-token")][..]] {
            let response = post_initialize(&url, extra).await;

            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(
                response
                    .headers()
                    .get(header::WWW_AUTHENTICATE)
                    .is_some_and(|value| value.to_str().unwrap().starts_with("Bearer"))
            );
        }
    }

    #[tokio::test]
    async fn a_regular_user_is_forbidden() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "alice", "account_holder").await;

        let response =
            post_initialize(&url, &[("authorization", &format!("Bearer {token}"))]).await;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn a_browser_origin_is_refused_even_with_an_admin_token() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "root", "admin").await;

        let response = post_initialize(
            &url,
            &[
                ("authorization", &format!("Bearer {token}")),
                ("origin", "https://evil.example"),
            ],
        )
        .await;

        assert!(response.status().is_client_error(), "{}", response.status());
    }

    #[tokio::test]
    async fn an_admin_gets_every_admin_action_as_a_tool() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "root", "admin").await;
        let client = connect(&url, &token).await;

        let mut tools: Vec<_> = client
            .list_all_tools()
            .await
            .unwrap()
            .into_iter()
            .map(|tool| tool.name.to_string())
            .collect();
        tools.sort();

        assert_eq!(
            tools,
            [
                "create_icon",
                "create_script",
                "delete_account",
                "delete_client",
                "delete_script",
                "delete_user",
                "get_account",
                "get_client",
                "get_icon",
                "get_report",
                "get_script",
                "get_stats",
                "get_stats_history",
                "get_user",
                "list_accounts",
                "list_audit_events",
                "list_clients",
                "list_plans",
                "list_reports",
                "list_scripts",
                "list_sessions",
                "list_users",
                "move_user_to_account",
                "revoke_session",
                "revoke_user_sessions",
                "set_account_plan",
                "set_client",
                "set_plan",
                "set_script_visibility",
                "set_user_role",
                "update_script",
            ]
        );
    }

    #[tokio::test]
    async fn an_admin_lists_filters_and_reads_reports() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "root", "admin").await;
        let script_id = Uuid::now_v7();
        let failed = insert_report(
            &database,
            script_id,
            json!({ "outcome": "failed", "error_code": 7, "logs": ["login refused"] }),
            1_700_000_100,
        )
        .await;
        insert_report(
            &database,
            script_id,
            json!({ "outcome": "succeeded" }),
            1_700_000_000,
        )
        .await;
        insert_report(
            &database,
            Uuid::now_v7(),
            json!({ "outcome": "failed" }),
            1_700_000_200,
        )
        .await;
        let client = connect(&url, &token).await;

        let page = output(
            call(
                &client,
                "list_reports",
                json!({ "script_id": script_id.to_string(), "outcome": "failed" }),
            )
            .await,
        );
        assert_eq!(page["total"], 1);
        let summary = &page["reports"][0];
        assert_eq!(summary["id"], failed.to_string());
        assert_eq!(summary["error_code"], 7);
        assert_eq!(summary["device_type"], "android");
        assert_eq!(summary["user_note"], "it broke");
        assert_eq!(summary["created_at"], "2023-11-14T22:15:00Z");

        let all = output(call(&client, "list_reports", json!({ "limit": 2 })).await);
        assert_eq!(all["total"], 3);
        assert_eq!(all["reports"].as_array().unwrap().len(), 2);

        let report = output(
            call(
                &client,
                "get_report",
                json!({ "report_id": failed.to_string() }),
            )
            .await,
        );
        assert_eq!(report["report"]["logs"][0], "login refused");
        assert_eq!(report["summary"]["script_version"], 4);
    }

    #[tokio::test]
    async fn a_failing_tool_tells_the_model_why() {
        let (url, database) = start_server().await;
        let (admin_id, token) = insert_user(&database, "root", "admin").await;
        let client = connect(&url, &token).await;

        let message = error_message(
            call(
                &client,
                "delete_user",
                json!({ "user_id": admin_id.to_string() }),
            )
            .await,
        );
        assert!(!message.is_empty());

        let message =
            error_message(call(&client, "get_report", json!({ "report_id": "not-a-uuid" })).await);
        assert!(message.contains("report_id"), "{message}");

        let message = error_message(
            call(
                &client,
                "get_report",
                json!({ "report_id": Uuid::now_v7().to_string() }),
            )
            .await,
        );
        assert_eq!(message, "report not found");
    }

    #[tokio::test]
    async fn an_admin_acts_as_itself_and_changes_take_effect() {
        let (url, database) = start_server().await;
        let (_, root_token) = insert_user(&database, "root", "admin").await;
        let (other_id, other_token) = insert_user(&database, "other", "admin").await;
        let root = connect(&url, &root_token).await;

        let stats = output(call(&root, "get_stats", json!({})).await);
        assert_eq!(stats["admin_count"], 2);

        output(
            call(
                &root,
                "set_user_role",
                json!({ "user_id": other_id.to_string(), "role": "account_holder" }),
            )
            .await,
        );

        // Demoted: the very next request is refused.
        let response =
            post_initialize(&url, &[("authorization", &format!("Bearer {other_token}"))]).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        let users = output(call(&root, "list_users", json!({ "username_contains": "oth" })).await);
        assert_eq!(users["total"], 1);
        assert_eq!(users["users"][0]["role"], "account_holder");
    }

    #[tokio::test]
    async fn the_tools_that_change_something_are_audited() {
        let (url, database) = start_server().await;
        let (admin_id, token) = insert_user(&database, "root", "admin").await;
        let (other_id, _) = insert_user(&database, "other", "account_holder").await;
        let client = connect(&url, &token).await;

        output(
            call(
                &client,
                "set_user_role",
                json!({ "user_id": other_id.to_string(), "role": "admin" }),
            )
            .await,
        );
        error_message(
            call(
                &client,
                "delete_user",
                json!({ "user_id": admin_id.to_string() }),
            )
            .await,
        );
        // Reads aren't recorded.
        output(call(&client, "list_users", json!({})).await);

        let page = output(call(&client, "list_audit_events", json!({})).await);
        assert_eq!(page["total"], 2, "{page}");
        let events = page["events"].as_array().unwrap();
        // Newest first.
        assert_eq!(events[0]["method"], "mcp/delete_user");
        assert_eq!(events[0]["target_id"], admin_id.to_string());
        assert_eq!(events[0]["status_code"], "ERROR");
        assert_eq!(events[1]["method"], "mcp/set_user_role");
        assert_eq!(events[1]["actor_user_id"], admin_id.to_string());
        assert_eq!(events[1]["target_id"], other_id.to_string());
        assert_eq!(events[1]["status_code"], "OK");

        let page = output(
            call(
                &client,
                "list_audit_events",
                json!({ "target_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(page["total"], 1, "{page}");
    }

    #[tokio::test]
    async fn an_admin_deletes_an_account_but_never_its_own() {
        let (url, database) = start_server().await;
        let (admin_id, token) = insert_user(&database, "root", "admin").await;
        let (other_id, _) = insert_user(&database, "other", "account_holder").await;
        let client = connect(&url, &token).await;

        // `insert_user` gives each user an account sharing its id.
        let message = error_message(
            call(
                &client,
                "delete_account",
                json!({ "account_id": admin_id.to_string() }),
            )
            .await,
        );
        assert!(message.contains("own account"), "{message}");

        let done = output(
            call(
                &client,
                "delete_account",
                json!({ "account_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(done["done"], "account deleted");

        let message = error_message(
            call(
                &client,
                "get_account",
                json!({ "account_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(message, "account not found");
        let message = error_message(
            call(
                &client,
                "get_user",
                json!({ "user_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(message, "user not found");
        let accounts = output(call(&client, "list_accounts", json!({})).await);
        assert_eq!(accounts["total"], 1, "{accounts}");

        let message = error_message(
            call(
                &client,
                "delete_account",
                json!({ "account_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(message, "account not found");

        // Audited against the account.
        let page = output(
            call(
                &client,
                "list_audit_events",
                json!({ "target_id": other_id.to_string() }),
            )
            .await,
        );
        assert_eq!(page["total"], 2, "{page}");
        assert_eq!(page["events"][0]["method"], "mcp/delete_account");
    }

    #[tokio::test]
    async fn an_admin_moves_a_user_to_another_account_and_out_to_its_own() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "root", "admin").await;
        let (alice_id, _) = insert_user(&database, "alice", "account_holder").await;
        let (bob_id, _) = insert_user(&database, "bob", "account_holder").await;
        let client = connect(&url, &token).await;

        let moved = output(
            call(
                &client,
                "move_user_to_account",
                json!({ "user_id": alice_id.to_string(), "account_id": bob_id.to_string() }),
            )
            .await,
        );
        assert_eq!(moved["account_id"], bob_id.to_string());
        let alice = output(
            call(
                &client,
                "get_user",
                json!({ "user_id": alice_id.to_string() }),
            )
            .await,
        );
        assert_eq!(alice["user"]["role"], "account_user", "{alice}");
        // Her own account, left empty, went.
        let message = error_message(
            call(
                &client,
                "get_account",
                json!({ "account_id": alice_id.to_string() }),
            )
            .await,
        );
        assert_eq!(message, "account not found");
        // Bob's account still has alice: he can't leave it.
        let message = error_message(
            call(
                &client,
                "move_user_to_account",
                json!({ "user_id": bob_id.to_string() }),
            )
            .await,
        );
        assert!(message.contains("other users"), "{message}");
        // An account user can't be promoted.
        let message = error_message(
            call(
                &client,
                "set_user_role",
                json!({ "user_id": alice_id.to_string(), "role": "admin" }),
            )
            .await,
        );
        assert!(message.contains("account user"), "{message}");

        // Out to a new account of her own, without an `account_id`.
        let moved = output(
            call(
                &client,
                "move_user_to_account",
                json!({ "user_id": alice_id.to_string() }),
            )
            .await,
        );
        let account_id = moved["account_id"].as_str().unwrap().to_string();
        let account = output(
            call(
                &client,
                "get_account",
                json!({ "account_id": account_id.clone() }),
            )
            .await,
        );
        assert_eq!(account["account"]["plan_id"], "free", "{account}");
        assert_eq!(
            account["account"]["principal_user_id"],
            alice_id.to_string()
        );
        assert_eq!(account["users"][0]["role"], "account_holder", "{account}");

        // Audited against the user moved.
        let page = output(
            call(
                &client,
                "list_audit_events",
                json!({ "target_id": alice_id.to_string() }),
            )
            .await,
        );
        assert_eq!(page["total"], 3, "{page}");
        assert_eq!(page["events"][0]["method"], "mcp/move_user_to_account");
    }

    #[tokio::test]
    async fn an_admin_reads_accounts_sessions_and_sets_plans() {
        let (url, database) = start_server().await;
        let (_, token) = insert_user(&database, "root", "admin").await;
        let (other_id, _) = insert_user(&database, "other", "account_holder").await;
        let client = connect(&url, &token).await;

        let user = output(
            call(
                &client,
                "get_user",
                json!({ "user_id": other_id.to_string() }),
            )
            .await,
        );
        let account_id = user["user"]["account_id"].as_str().unwrap().to_string();

        let account = output(
            call(
                &client,
                "get_account",
                json!({ "account_id": account_id.clone() }),
            )
            .await,
        );
        assert_eq!(account["users"][0]["username"], "other", "{account}");
        assert_eq!(account["open_sessions"], 1, "{account}");

        let accounts = output(call(&client, "list_accounts", json!({})).await);
        assert_eq!(accounts["total"], 2, "{accounts}");

        let sessions = output(call(&client, "list_sessions", json!({})).await);
        assert_eq!(sessions["total"], 2, "{sessions}");

        let plan = output(
            call(
                &client,
                "set_plan",
                json!({
                    "id": "pro",
                    "max_users": 1,
                    "max_scripts": 50,
                    "max_sessions": 10,
                    "max_size": 1_000_000_000u64,
                }),
            )
            .await,
        );
        assert_eq!(plan["id"], "pro", "{plan}");
        let plans = output(call(&client, "list_plans", json!({})).await);
        assert!(
            plans["plans"]
                .as_array()
                .unwrap()
                .iter()
                .any(|plan| plan["id"] == "pro"),
            "{plans}"
        );

        // The server's background job samples the stats as it starts, at
        // most once a day.
        let history = output(call(&client, "get_stats_history", json!({})).await);
        assert!(
            history["samples"].as_array().unwrap().len() <= 1,
            "{history}"
        );
    }

    #[tokio::test]
    async fn an_admin_creates_reads_and_updates_a_script() {
        let (url, database) = start_server().await;
        let (admin_id, token) = insert_user(&database, "root", "admin").await;
        let client = connect(&url, &token).await;
        let content = json!({
            "name": "Impots",
            "script": "return 1",
            "type": "scraper",
            "allowed_domains": ["impots.gouv.fr"],
            "parameters": {
                "method": {
                    "label": "Méthode",
                    "choices": [{ "value": "sms", "label": "SMS" }],
                },
            },
        });

        let created = output(call(&client, "create_script", json!({ "content": content })).await);
        assert_eq!(created["owner_user_id"], admin_id.to_string());
        assert_eq!(created["version"], 1);
        let script_id = created["id"].as_str().unwrap().to_string();

        let mut updated_content = content.clone();
        updated_content["script"] = json!("return 2");
        let updated = output(
            call(
                &client,
                "update_script",
                json!({ "script_id": script_id, "content": updated_content }),
            )
            .await,
        );
        assert_eq!(updated["version"], 2);

        // Its creation is audited with the new script's id, as over gRPC.
        let page = output(
            call(
                &client,
                "list_audit_events",
                json!({ "target_id": script_id }),
            )
            .await,
        );
        let methods: Vec<_> = page["events"]
            .as_array()
            .unwrap()
            .iter()
            .map(|event| event["method"].as_str().unwrap().to_string())
            .collect();
        assert_eq!(methods, ["mcp/update_script", "mcp/create_script"]);

        let fetched = output(call(&client, "get_script", json!({ "script_id": script_id })).await);
        assert_eq!(fetched["script"], "return 2");
        assert_eq!(fetched["type"], "scraper");
        assert_eq!(
            fetched["parameters"]["method"]["choices"][0]["value"],
            "sms"
        );
    }

    fn headers(authorization: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::AUTHORIZATION, authorization.parse().unwrap());
        headers
    }

    #[test]
    fn reads_a_bearer_token_whatever_the_schemes_case() {
        assert_eq!(bearer_token(&headers("Bearer abc")), Some("abc"));
        assert_eq!(bearer_token(&headers("bearer abc")), Some("abc"));
        assert_eq!(bearer_token(&headers("BEARER  abc ")), Some("abc"));
    }

    #[test]
    fn rejects_anything_but_a_bearer_token() {
        assert_eq!(bearer_token(&HeaderMap::new()), None);
        assert_eq!(bearer_token(&headers("Basic abc")), None);
        assert_eq!(bearer_token(&headers("Bearer")), None);
        assert_eq!(bearer_token(&headers("Bearer ")), None);
        assert_eq!(bearer_token(&headers("abc")), None);
    }
}
