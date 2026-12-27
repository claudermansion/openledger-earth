// Panicking is how a test fails; this also covers the helper functions.
#![allow(clippy::unwrap_used)]

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use node_p2p::LedgerState;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn call(app: &Router, method: Method, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, body)
}

fn app() -> Router {
    api_gateway::router(LedgerState::in_memory().unwrap().into_shared())
}

#[tokio::test]
async fn health_has_the_specified_shape() {
    let (status, body) = call(&app(), Method::GET, "/health").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        body,
        json!({
            "status": "100% Verifiziert",
            "active_nodes": 142,
            "region": "AT / EU",
            "verifiability_score": 99.8
        })
    );
}

#[tokio::test]
async fn anomaly_then_reset_round_trip() {
    let app = app();
    let uri = "/api/v1/batches/AT-STEEL-2026-02";
    let (_, initial) = call(&app, Method::GET, "/api/v1/batches").await;
    assert_eq!(initial.as_array().unwrap().len(), 2);

    let simulate = format!("{uri}/simulate-anomaly");
    let (status, report) = call(&app, Method::POST, &simulate).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(report["rejected_event"]["co2_emissions_kg"], 4_500);

    let (_, batch) = call(&app, Method::GET, uri).await;
    assert_eq!(batch["status"]["state"], "Halted");
    assert_eq!(batch["events"].as_array().unwrap().len(), 4);

    let (_, logs) = call(&app, Method::GET, "/api/v1/guardian/logs").await;
    assert_eq!(logs[0]["status"], "ALERT");

    let (status, _) = call(&app, Method::POST, &simulate).await;
    assert_eq!(status, StatusCode::CONFLICT);

    let (status, _) = call(&app, Method::POST, "/api/v1/reset").await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (_, after) = call(&app, Method::GET, "/api/v1/batches").await;
    assert_eq!(after, initial);
}

#[tokio::test]
async fn unknown_batch_is_404() {
    let app = app();
    for (method, uri) in [
        (Method::GET, "/api/v1/batches/NOPE"),
        (Method::POST, "/api/v1/batches/NOPE/simulate-anomaly"),
    ] {
        let (status, body) = call(&app, method, uri).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(body["error"].as_str().unwrap().contains("NOPE"));
    }
}

#[tokio::test]
async fn cors_is_open_for_local_frontends() {
    let request = Request::builder()
        .uri("/health")
        .header(header::ORIGIN, "http://localhost:5173")
        .body(Body::empty())
        .unwrap();
    let response = app().oneshot(request).await.unwrap();
    assert_eq!(response.headers()[header::ACCESS_CONTROL_ALLOW_ORIGIN], "*");
}

async fn post_event(app: &Router, event: &Value) -> StatusCode {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/events")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(event.to_string()))
        .unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn submitting_events_maps_refusals_to_status_codes() {
    let app = app();
    let uri = "/api/v1/batches/AT-TIMBER-2026-01";
    let (_, batch) = call(&app, Method::GET, uri).await;
    let replayed = batch["events"][0].clone();
    assert_eq!(post_event(&app, &replayed).await, StatusCode::CONFLICT);

    let mut forged = replayed.clone();
    forged["co2_emissions_kg"] = json!(1);
    assert_eq!(post_event(&app, &forged).await, StatusCode::FORBIDDEN);

    let mut unknown = replayed;
    unknown["batch_id"] = json!("NOPE");
    assert_eq!(post_event(&app, &unknown).await, StatusCode::NOT_FOUND);

    let (_, after) = call(&app, Method::GET, uri).await;
    assert_eq!(after, batch);
}
