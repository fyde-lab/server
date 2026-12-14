use std::net::SocketAddr;

#[tokio::main]
async fn main() {
    if let Err(err) = fyde_server::init_logging() {
        eprintln!("fyde-server: {err}");
        std::process::exit(1);
    }

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres@127.0.0.1:5432/fyde".to_string());
    // Registration is open to anyone, so the operator names the one user
    // to be made an admin when it registers (see `users::AdminBootstrap`).
    let admin_username = std::env::var("FYDE_ADMIN_USERNAME")
        .ok()
        .filter(|username| !username.is_empty());
    // The script store (fyde-lab/store) scripts and icons are read from.
    let store_url = match std::env::var("FYDE_STORE_URL") {
        Ok(url) if !url.is_empty() => url,
        _ => {
            eprintln!("fyde-server: FYDE_STORE_URL must be set to the script store's URL");
            std::process::exit(1);
        }
    };
    let grpc_addr = SocketAddr::from(([0, 0, 0, 0], 40051));
    // The admin MCP server (admin sessions only), on its own port; "off"
    // disables it. An invalid address fails startup rather than silently
    // running without it.
    let mcp_addr = match std::env::var("FYDE_MCP_ADDR").ok().as_deref() {
        None | Some("") => Some(SocketAddr::from(([0, 0, 0, 0], 40052))),
        Some("off") => None,
        Some(addr) => match addr.parse() {
            Ok(addr) => Some(addr),
            Err(err) => {
                eprintln!("fyde-server: invalid FYDE_MCP_ADDR {addr:?}: {err}");
                std::process::exit(1);
            }
        },
    };

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting fyde-server");

    if let Err(err) = fyde_server::run(
        grpc_addr,
        mcp_addr,
        &database_url,
        &store_url,
        admin_username,
    )
    .await
    {
        tracing::error!(error = %err, "server stopped");
        std::process::exit(1);
    }
}
