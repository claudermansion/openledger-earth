//! REST API over the shared ledger state.
#![forbid(unsafe_code)]

mod guard;

use std::error::Error;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ai_guardian::GuardianLogEntry;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use ledger_kernel::{SupplyChainBatch, SupplyChainEvent};
use node_p2p::{SharedLedger, Snapshot, StateError, SyncReport};
use serde::Serialize;

pub use guard::protected;

/// Most events one import may carry: each is persisted under the ledger lock.
const MAX_IMPORT_EVENTS: usize = 1_000;
/// Largest snapshot taken from a peer (#20 makes the sync incremental).
const MAX_SNAPSHOT_BYTES: u64 = 64 * 1024 * 1024;

/// Another node whose snapshots are taken over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub url: String,
    pub pubkey: String,
}

impl Peer {
    /// Parses `<url>=<node public key>`.
    #[must_use]
    pub fn parse(entry: &str) -> Option<Self> {
        let (url, pubkey) = entry.trim().rsplit_once('=')?;
        let is_key = pubkey.len() == 64 && pubkey.bytes().all(|b| b.is_ascii_hexdigit());
        (url.starts_with("http") && is_key).then(|| Self {
            url: url.trim_end_matches('/').to_owned(),
            pubkey: pubkey.to_ascii_lowercase(),
        })
    }
}

fn now_utc() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Fetches the snapshot of `peer` and applies it. The ledger is only locked
/// while applying.
pub async fn sync_once(
    ledger: &SharedLedger,
    peer: &Peer,
) -> Result<SyncReport, Box<dyn Error + Send + Sync>> {
    let url = format!("{}/api/v1/snapshot", peer.url);
    let body = tokio::task::spawn_blocking(move || {
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(10)))
            .build()
            .into();
        agent
            .get(url)
            .call()?
            .body_mut()
            .with_config()
            .limit(MAX_SNAPSHOT_BYTES)
            .read_to_string()
    })
    .await??;
    let snapshot: Snapshot = serde_json::from_str(&body)?;
    let report = ledger
        .write()
        .await
        .apply_snapshot(snapshot, &peer.pubkey, now_utc())?;
    Ok(report)
}

/// Builds the application router. Without a node key no snapshot is served.
pub fn router(ledger: SharedLedger, node_key: Option<SigningKey>) -> Router {
    let mut router = Router::new();
    if let Some(key) = node_key {
        router = router.route(
            "/api/v1/snapshot",
            get(move |State(ledger): State<SharedLedger>| async move {
                ledger
                    .read()
                    .await
                    .snapshot(&key)
                    .map(Json)
                    .map_err(ApiError::from)
            }),
        );
    }
    router
        .route("/health", get(health))
        .route("/api/v1/batches", get(list_batches))
        .route("/api/v1/batches/{id}", get(get_batch))
        .route(
            "/api/v1/batches/{id}/simulate-anomaly",
            post(simulate_anomaly),
        )
        .route("/api/v1/events", post(submit_event))
        .route("/api/v1/events/import", post(import_events))
        .route("/api/v1/guardian/logs", get(guardian_logs))
        .route("/api/v1/reset", post(reset))
        .layer(middleware::from_fn(guard::refuse_browser_writes))
        .with_state(ledger)
}

#[derive(Debug, Serialize)]
struct Health {
    status: &'static str,
    active_nodes: u32,
    region: &'static str,
    verifiability_score: f64,
}

/// Static demo values; they are not derived from the ledger.
async fn health() -> Json<Health> {
    Json(Health {
        status: "100% Verifiziert",
        active_nodes: 142,
        region: "AT / EU",
        verifiability_score: 99.8,
    })
}

async fn list_batches(State(ledger): State<SharedLedger>) -> Json<Vec<SupplyChainBatch>> {
    Json(ledger.read().await.batches().to_vec())
}

async fn get_batch(
    State(ledger): State<SharedLedger>,
    Path(id): Path<String>,
) -> Result<Json<SupplyChainBatch>, ApiError> {
    let ledger = ledger.read().await;
    ledger
        .batch(&id)
        .cloned()
        .map(Json)
        .ok_or_else(|| StateError::BatchNotFound(id).into())
}

async fn guardian_logs(State(ledger): State<SharedLedger>) -> Json<Vec<GuardianLogEntry>> {
    Json(ledger.read().await.logs_newest_first())
}

#[derive(Debug, Serialize)]
struct AnomalyReport {
    /// The submitted step. It is not part of the batch's chain.
    rejected_event: SupplyChainEvent,
    batch: SupplyChainBatch,
}

async fn simulate_anomaly(
    State(ledger): State<SharedLedger>,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    let mut ledger = ledger.write().await;
    if !ledger.demo_enabled() {
        return Ok(demo_disabled());
    }
    let rejected_event = ledger.simulate_anomaly(&id, now_utc())?;
    let batch = ledger
        .batch(&id)
        .cloned()
        .ok_or(StateError::BatchNotFound(id))?;
    tracing::warn!(batch_id = %batch.id, "anomaly simulated, batch halted");
    Ok(Json(AnomalyReport {
        rejected_event,
        batch,
    })
    .into_response())
}

/// Without the demo key, strangers must not halt or reset anything.
fn demo_disabled() -> Response {
    let body = serde_json::json!({ "error": "Demo-Funktionen sind abgeschaltet" });
    (StatusCode::FORBIDDEN, Json(body)).into_response()
}

async fn submit_event(
    State(ledger): State<SharedLedger>,
    Json(event): Json<SupplyChainEvent>,
) -> Result<(StatusCode, Json<SupplyChainBatch>), ApiError> {
    let batch = ledger
        .write()
        .await
        .submit_event(event)
        .inspect_err(|error| tracing::warn!(%error, "event refused"))?;
    Ok((StatusCode::CREATED, Json(batch)))
}

#[derive(Debug, Serialize)]
struct ImportReport {
    imported: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

/// Reads signed events from a JSON array or, with `Content-Type: text/csv`,
/// from CSV with the field names as header.
fn parse_events(headers: &HeaderMap, body: &str) -> Result<Vec<SupplyChainEvent>, String> {
    let csv = headers
        .get(header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.starts_with("text/csv"));
    let body = body.trim_start_matches('\u{feff}');
    let parsed = if csv {
        csv::Reader::from_reader(body.as_bytes())
            .deserialize()
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())
    } else {
        serde_json::from_str(body).map_err(|error| error.to_string())
    };
    let events: Vec<SupplyChainEvent> = parsed?;
    if events.len() > MAX_IMPORT_EVENTS {
        return Err(format!("Höchstens {MAX_IMPORT_EVENTS} Events je Import"));
    }
    for (index, event) in events.iter().enumerate() {
        event
            .check_limits()
            .map_err(|error| format!("Event {}: {error}", index + 1))?;
    }
    Ok(events)
}

/// Submits events in file order and stops at the first one that is refused.
/// The whole file is parsed and checked against the input limits first, so a
/// malformed or oversized row imports nothing. Events
/// accepted before a refusal stay, the chain is append-only.
async fn import_events(
    State(ledger): State<SharedLedger>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let events = match parse_events(&headers, &body) {
        Ok(events) => events,
        Err(error) => {
            let report = ImportReport {
                imported: 0,
                error: Some(error),
            };
            return (StatusCode::BAD_REQUEST, Json(report)).into_response();
        }
    };
    let mut ledger = ledger.write().await;
    for (imported, event) in events.iter().enumerate() {
        if let Err(error) = ledger.submit_event(event.clone()) {
            tracing::warn!(%error, imported, "import stopped");
            let (status, message) = ApiError(error).parts();
            let report = ImportReport {
                imported,
                error: Some(format!("Event {}: {message}", imported + 1)),
            };
            return (status, Json(report)).into_response();
        }
    }
    let report = ImportReport {
        imported: events.len(),
        error: None,
    };
    (StatusCode::CREATED, Json(report)).into_response()
}

async fn reset(State(ledger): State<SharedLedger>) -> Result<Response, ApiError> {
    let mut ledger = ledger.write().await;
    if !ledger.demo_enabled() {
        return Ok(demo_disabled());
    }
    ledger.reset()?;
    tracing::info!("ledger reset to signed initial state");
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[derive(Debug)]
struct ApiError(StateError);

impl From<StateError> for ApiError {
    fn from(error: StateError) -> Self {
        Self(error)
    }
}

impl ApiError {
    /// Status code and the message that may be told to the caller.
    fn parts(&self) -> (StatusCode, String) {
        let status = match self.0 {
            StateError::Invalid(_) => StatusCode::BAD_REQUEST,
            StateError::BatchNotFound(_) => StatusCode::NOT_FOUND,
            StateError::BatchAlreadyHalted(_) | StateError::Stale(_) => StatusCode::CONFLICT,
            StateError::Unauthorized(_) => StatusCode::FORBIDDEN,
            StateError::Rejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            StateError::Storage(_)
            | StateError::Corrupted(_)
            | StateError::InvalidIssuerKey
            | StateError::InvalidRules(_)
            | StateError::InvalidSnapshot(_) => {
                // Details stay in the server log, not in the response.
                tracing::error!(error = %self.0, "ledger storage failed");
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "interner Speicherfehler".to_owned(),
                );
            }
        };
        (status, self.0.to_string())
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let (status, message) = self.parts();
        (status, Json(serde_json::json!({ "error": message }))).into_response()
    }
}
