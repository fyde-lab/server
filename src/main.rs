#[tokio::main]
async fn main() {
    if let Err(err) = fyde_server::init_logging() {
        eprintln!("fyde-server: {err}");
        std::process::exit(1);
    }

    let database_url = std::env::var("DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres@127.0.0.1:5432/fyde".to_string());
    let grpc_addr = "0.0.0.0:40051".parse().unwrap();

    tracing::info!(version = env!("CARGO_PKG_VERSION"), "starting fyde-server");

    if let Err(err) = fyde_server::run(grpc_addr, &database_url).await {
        tracing::error!(error = %err, "server stopped");
        std::process::exit(1);
    }
}
