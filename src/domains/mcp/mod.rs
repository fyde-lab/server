//! An MCP (Model Context Protocol) server exposing the server's
//! administration to AI agents: every action of the admin API
//! (`admin.v1.AdminService`, `clients.v1.ClientsService`) and what the admin
//! panel reads besides (a script's source, icons, attribute definitions) is
//! a tool — the reports clients upload after a run especially, which is what
//! an agent investigating failing scripts needs.
//!
//! A transport adapter only, like a `grpc_handler.rs`: no storage, no
//! business logic. Each tool translates JSON into a call to the same
//! services the gRPC handlers use, so validation and rules apply identically.
//!
//! Served on its own port (`FYDE_MCP_ADDR`, see `main.rs`) over MCP's
//! streamable HTTP transport, stateless, at [`MCP_PATH`]. Every request must
//! carry `authorization: Bearer <session token>` of a session whose user is
//! an admin, checked on every request ([`server`]'s `require_admin`): 401
//! without a valid session, 403 for a non-admin.

mod handler;
mod models;
mod server;

pub use handler::AdminTools;
pub use server::{MCP_PATH, serve};
