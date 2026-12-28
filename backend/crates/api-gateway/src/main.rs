#![forbid(unsafe_code)]

use std::error::Error;
use std::net::SocketAddr;
use std::time::Duration;

use api_gateway::Peer;
use ed25519_dalek::SigningKey;
use node_p2p::{LedgerState, SharedLedger, SyncReport};
use tokio::net::TcpListener;

/// Loopback only by default: there is no TLS.
const DEFAULT_ADDR: &str = "127.0.0.1:8080";
const DEFAULT_DATABASE: &str = "openledger.db";
const DEFAULT_SYNC_INTERVAL_SECS: u64 = 10;
/// Requests per client in ten seconds.
const DEFAULT_RATE_LIMIT: u32 = 200;

/// Reads a key file as written by `openledger keygen`.
fn node_key(path: &str) -> Result<SigningKey, Box<dyn Error>> {
    let mut seed = [0_u8; 32];
    hex::decode_to_slice(std::fs::read_to_string(path)?.trim(), &mut seed)
        .map_err(|_| "NODE_KEY_FILE enthält keinen 32-Byte-Hex-Schlüssel")?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Pulls from every peer, forever. A peer that fails is tried again.
async fn sync_loop(ledger: SharedLedger, peers: Vec<Peer>, interval: Duration) {
    let mut ticker = tokio::time::interval(interval);
    loop {
        ticker.tick().await;
        for peer in &peers {
            match api_gateway::sync_once(&ledger, peer).await {
                Ok(report) if report == SyncReport::default() => {}
                Ok(report) => tracing::info!(peer = %peer.url, ?report, "snapshot applied"),
                Err(error) => tracing::warn!(peer = %peer.url, %error, "sync failed"),
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing_subscriber::fmt::init();

    let addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| DEFAULT_ADDR.to_owned());
    let database = std::env::var("DATABASE_PATH").unwrap_or_else(|_| DEFAULT_DATABASE.to_owned());
    let mut ledger = LedgerState::open(&database)?;
    // The demo key is public: switch it off wherever others can reach the API.
    match std::env::var("DEMO_ISSUER").as_deref() {
        Ok("off") => ledger.revoke_demo_issuer(),
        Ok("on") | Err(_) => {}
        Ok(other) => return Err(format!("DEMO_ISSUER muss on oder off sein: {other}").into()),
    }
    // Comma separated hex public keys of admitted issuers.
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
    let key = std::env::var("NODE_KEY_FILE")
        .ok()
        .map(|path| node_key(&path))
        .transpose()?;
    // Comma separated `<url>=<node public key>`.
    let peers = std::env::var("PEERS")
        .unwrap_or_default()
        .split(',')
        .filter(|entry| !entry.trim().is_empty())
        .map(|entry| Peer::parse(entry).ok_or_else(|| format!("Ungültiger Peer: {entry}")))
        .collect::<Result<Vec<_>, _>>()?;
    let interval = match std::env::var("SYNC_INTERVAL_SECS") {
        Ok(value) => value.parse()?,
        Err(_) => DEFAULT_SYNC_INTERVAL_SECS,
    };
    if interval == 0 {
        return Err("SYNC_INTERVAL_SECS muss grösser als 0 sein".into());
    }
    let rate_limit = match std::env::var("RATE_LIMIT") {
        Ok(value) => value.parse()?,
        Err(_) => DEFAULT_RATE_LIMIT,
    };
    // Comma separated DNS names under which the node is reached, see `protected`.
    let allowed_hosts = std::env::var("ALLOWED_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|host| !host.is_empty())
        .map(str::to_owned)
        .collect();
    // Switches on `reset` and `simulate-anomaly`.
    let admin_token = std::env::var("ADMIN_TOKEN")
        .ok()
        .filter(|token| !token.is_empty());
    if admin_token
        .as_ref()
        .is_some_and(|token| token.len() < api_gateway::MIN_ADMIN_TOKEN_CHARS)
    {
        return Err(format!(
            "ADMIN_TOKEN braucht mindestens {} Zeichen",
            api_gateway::MIN_ADMIN_TOKEN_CHARS
        )
        .into());
    }
    let ledger = ledger.into_shared();
    if !peers.is_empty() {
        tokio::spawn(sync_loop(
            ledger.clone(),
            peers,
            Duration::from_secs(interval),
        ));
    }
    let listener = TcpListener::bind(&addr).await?;
    tracing::info!("OpenLedger Earth API auf http://{}", listener.local_addr()?);

    let app = api_gateway::protected(
        api_gateway::router(ledger, key, admin_token),
        rate_limit,
        allowed_hosts,
    );
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(async {
        if let Err(error) = tokio::signal::ctrl_c().await {
            tracing::error!(%error, "Ctrl-C-Handler nicht verfügbar");
        }
    })
    .await?;
    Ok(())
}
