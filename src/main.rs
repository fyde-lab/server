use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();

    let database_url =
        std::env::var("DATABASE_URL").unwrap_or_else(|_| "sqlite://fyde.db".to_string());
    let grpc_addr = "0.0.0.0:40051".parse().unwrap();

    tracing::info!("gRPC listening on {grpc_addr}");

    fyde_server::run(grpc_addr, &database_url)
        .await
        .expect("server failed");
}
