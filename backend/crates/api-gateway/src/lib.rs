//! REST API over the shared ledger state.
#![forbid(unsafe_code)]

use std::time::{SystemTime, UNIX_EPOCH};

use ai_guardian::GuardianLogEntry;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use ledger_kernel::{SupplyChainBatch, SupplyChainEvent};
use node_p2p::{SharedLedger, StateError};
use serde::Serialize;
use tower_http::cors::CorsLayer;

/// Builds the application router.
pub fn router(ledger: SharedLedger) -> Router {
    Router::new()
        .route("/health", get(health))
        .route("/api/v1/batches", get(list_batches))
        .route("/api/v1/batches/{id}", get(get_batch))
        .route(
            "/api/v1/batches/{id}/simulate-anomaly",
            post(simulate_anomaly),
        )
        .route("/api/v1/events", post(submit_event))
        .route("/api/v1/guardian/logs", get(guardian_logs))
        .route("/api/v1/reset", post(reset))
        .layer(CorsLayer::permissive())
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
) -> Result<Json<AnomalyReport>, ApiError> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let mut ledger = ledger.write().await;
    let rejected_event = ledger.simulate_anomaly(&id, now)?;
    let batch = ledger
        .batch(&id)
        .cloned()
        .ok_or(StateError::BatchNotFound(id))?;
    tracing::warn!(batch_id = %batch.id, "anomaly simulated, batch halted");
    Ok(Json(AnomalyReport {
        rejected_event,
        batch,
    }))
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

async fn reset(State(ledger): State<SharedLedger>) -> Result<StatusCode, ApiError> {
    ledger.write().await.reset()?;
    tracing::info!("ledger reset to signed initial state");
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Debug)]
struct ApiError(StateError);

impl From<StateError> for ApiError {
    fn from(error: StateError) -> Self {
        Self(error)
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let status = match self.0 {
            StateError::BatchNotFound(_) => StatusCode::NOT_FOUND,
            StateError::BatchAlreadyHalted(_) | StateError::Stale(_) => StatusCode::CONFLICT,
            StateError::Unauthorized(_) => StatusCode::FORBIDDEN,
            StateError::Rejected(_) => StatusCode::UNPROCESSABLE_ENTITY,
            StateError::Storage(_)
            | StateError::Corrupted(_)
            | StateError::InvalidIssuerKey
            | StateError::InvalidRules(_) => {
                // Details stay in the server log, not in the response.
                tracing::error!(error = %self.0, "ledger storage failed");
                let body = serde_json::json!({ "error": "interner Speicherfehler" });
                return (StatusCode::INTERNAL_SERVER_ERROR, Json(body)).into_response();
            }
        };
        (
            status,
            Json(serde_json::json!({ "error": self.0.to_string() })),
        )
            .into_response()
    }
}
