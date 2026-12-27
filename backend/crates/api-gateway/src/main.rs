#![forbid(unsafe_code)]

use std::error::Error;

use node_p2p::LedgerState;
use tokio::net::TcpListener;

/// Loopback only by default: the API has no authentication.
const DEFAULT_ADDR: &str = "127.0.0.1:8080";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();

    let addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.to_owned());
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("OpenLedger Earth API auf http://{}", listener.local_addr()?);

    axum::serve(listener, api_gateway::router(LedgerState::shared()))
        .with_graceful_shutdown(async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "Ctrl-C-Handler nicht verfügbar");
            }
        })
        .await?;
    Ok(())
}
