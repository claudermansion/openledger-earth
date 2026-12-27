#![forbid(unsafe_code)]

use std::error::Error;

use node_p2p::LedgerState;
use tokio::net::TcpListener;

/// Loopback only by default: the API has no authentication.
const DEFAULT_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DATABASE: &str = "openledger.db";

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();

    let addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.to_owned());
    let database = std::env::var("DATABASE_PATH").unwrap_or_else(|_| DEFAULT_DATABASE.to_owned());
    let mut ledger = LedgerState::open(&database)?;
    // Comma separated hex public keys of issuers besides the demo key.
    let trusted = std::env::var("TRUSTED_ISSUERS").unwrap_or_default();
    for pubkey in trusted
        .split(',')
        .map(str::trim)
        .filter(|key| !key.is_empty())
    {
        ledger.admit_issuer(pubkey)?;
    }
    if let Ok(path) = std::env::var("GUARDIAN_RULES") {
        ledger.set_guardian_rules(&std::fs::read_to_string(path)?)?;
    }
    let ledger = ledger.into_shared();
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("OpenLedger Earth API auf http://{}", listener.local_addr()?);

    axum::serve(listener, api_gateway::router(ledger))
        .with_graceful_shutdown(async {
            if let Err(error) = tokio::signal::ctrl_c().await {
                tracing::error!(%error, "Ctrl-C-Handler nicht verfügbar");
            }
        })
        .await?;
    Ok(())
}
