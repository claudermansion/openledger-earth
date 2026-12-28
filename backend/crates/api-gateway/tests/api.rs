// Panicking is how a test fails; this also covers the helper functions.
#![allow(clippy::unwrap_used)]

use std::collections::BTreeMap;
use std::fmt::Write;

use api_gateway::Peer;
use axum::Router;
use axum::body::{Body, to_bytes};
use axum::http::{Method, Request, StatusCode, header};
use ed25519_dalek::SigningKey;
use ledger_kernel::{EventDraft, SupplyChainEvent};
use node_p2p::LedgerState;
use serde_json::{Value, json};
use tower::ServiceExt;

const TOKEN: &str = "test-token-0123456789";

async fn call(app: &Router, method: Method, uri: &str) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(method)
        .uri(uri)
        .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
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
    api_gateway::router(
        LedgerState::in_memory().unwrap().into_shared(),
        None,
        Some(TOKEN.to_owned()),
    )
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
async fn web_pages_cannot_read() {
    let request = Request::builder()
        .uri("/health")
        .header(header::ORIGIN, "https://example.org")
        .body(Body::empty())
        .unwrap();
    let response = app().oneshot(request).await.unwrap();
    assert!(
        !response
            .headers()
            .contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN)
    );
}

const ADMIN_URIS: [&str; 2] = [
    "/api/v1/batches/AT-TIMBER-2026-01/simulate-anomaly",
    "/api/v1/reset",
];

async fn post_with(app: &Router, uri: &str, authorization: Option<&str>) -> StatusCode {
    let mut request = Request::builder().method(Method::POST).uri(uri);
    if let Some(value) = authorization {
        request = request.header(header::AUTHORIZATION, value);
    }
    let request = request.body(Body::empty()).unwrap();
    app.clone().oneshot(request).await.unwrap().status()
}

#[tokio::test]
async fn admin_routes_need_the_token() {
    let app = app();
    let (_, before) = call(&app, Method::GET, "/api/v1/batches").await;
    let wrong = [
        None,
        Some("Bearer"),
        Some("Bearer wrong-token-0123456789"),
        Some("Bearer test-token-012345678"),
        Some(TOKEN),
    ];
    for uri in ADMIN_URIS {
        for authorization in wrong {
            let status = post_with(&app, uri, authorization).await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{uri} {authorization:?}");
        }
    }
    let (_, after) = call(&app, Method::GET, "/api/v1/batches").await;
    assert_eq!(after, before);
}

#[tokio::test]
async fn without_a_token_there_are_no_admin_routes() {
    let ledger = LedgerState::in_memory().unwrap().into_shared();
    let app = api_gateway::router(ledger, None, None);
    let bearer = format!("Bearer {TOKEN}");
    for uri in ADMIN_URIS {
        let status = post_with(&app, uri, Some(&bearer)).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
}

#[tokio::test]
async fn too_many_requests_are_429() {
    let app = api_gateway::protected(app(), 2, Vec::new());
    for expected in [
        StatusCode::OK,
        StatusCode::OK,
        StatusCode::TOO_MANY_REQUESTS,
    ] {
        let (status, _) = call(&app, Method::GET, "/health").await;
        assert_eq!(status, expected);
    }
}

#[tokio::test]
async fn a_foreign_host_name_is_refused() {
    let request = Request::builder()
        .uri("/api/v1/batches")
        .header(header::HOST, "evil.example:8080")
        .body(Body::empty())
        .unwrap();
    let app = api_gateway::protected(app(), 0, Vec::new());
    let response = app.oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::MISDIRECTED_REQUEST);
}

#[test]
fn peer_keys_are_compared_in_lowercase() {
    let peer = Peer::parse(&format!("http://a:1={}", "AB".repeat(32))).unwrap();
    assert_eq!(peer.pubkey, "ab".repeat(32));
    assert_eq!(
        Peer::parse(&format!("http://a:1={}", "zz".repeat(32))),
        None
    );
}

#[tokio::test]
async fn one_oversized_row_imports_nothing() {
    let (app, mut events) = import_fixture();
    events[1].location = "x".repeat(201);
    let body = serde_json::to_string(&events).unwrap();
    let (status, report) = import(&app, "application/json", body).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(report["imported"], 0);
    assert!(report["error"].as_str().unwrap().starts_with("Event 2:"));
}

#[tokio::test]
async fn oversized_input_is_400() {
    let (app, events) = import_fixture();
    let mut long = serde_json::to_value(&events[0]).unwrap();
    long["location"] = json!("x".repeat(201));
    assert_eq!(post_event(&app, &long).await, StatusCode::BAD_REQUEST);

    let many = serde_json::to_string(&vec![events[0].clone(); 1_001]).unwrap();
    let (status, report) = import(&app, "application/json", many).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(report["imported"], 0);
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

/// Two nodes over real HTTP: an alarm raised on one reaches the other.
#[tokio::test]
async fn a_node_pulls_the_halt_of_its_peer() {
    let key = SigningKey::from_bytes(&[3; 32]);
    let pubkey = hex::encode(key.verifying_key().to_bytes());
    let remote = LedgerState::in_memory().unwrap().into_shared();
    remote
        .write()
        .await
        .simulate_anomaly("AT-STEEL-2026-02", 0)
        .unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let app = api_gateway::router(remote, Some(key), None);
    tokio::spawn(async move { axum::serve(listener, app).await });

    let local = LedgerState::in_memory().unwrap().into_shared();
    let stranger = Peer::parse(&format!("{url}={}", "00".repeat(32))).unwrap();
    assert!(api_gateway::sync_once(&local, &stranger).await.is_err());
    let peer = Peer::parse(&format!("{url}/={pubkey}")).unwrap();
    let report = api_gateway::sync_once(&local, &peer).await.unwrap();
    assert_eq!(report.halted, ["AT-STEEL-2026-02"]);
}

#[tokio::test]
async fn snapshot_needs_a_node_key() {
    let (status, _) = call(&app(), Method::GET, "/api/v1/snapshot").await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(Peer::parse("node-b:8080"), None);
}

/// Two signed events that continue the timber batch, and the app trusting them.
fn import_fixture() -> (Router, Vec<SupplyChainEvent>) {
    let key = SigningKey::from_bytes(&[7; 32]);
    let mut ledger = LedgerState::in_memory().unwrap();
    ledger
        .admit_issuer(&hex::encode(key.verifying_key().to_bytes()))
        .unwrap();
    let mut previous = ledger
        .batch("AT-TIMBER-2026-01")
        .unwrap()
        .head_hash()
        .to_owned();
    let events = (4..6)
        .map(|step_index| {
            let event = EventDraft {
                batch_id: "AT-TIMBER-2026-01".to_owned(),
                step_index,
                step_name: "Montage, Teil".to_owned(),
                location: "Graz".to_owned(),
                previous_hash: previous.clone(),
                timestamp_utc: 1_780_000_000,
                co2_emissions_kg: 5,
                true_cost_cents: 500,
                sensor_source: "METER:ERP-1".to_owned(),
                mass_kg: None,
                distance_km: None,
                energy_kwh: None,
                commitments: BTreeMap::new(),
            }
            .sign(&key);
            previous.clone_from(&event.event_hash);
            event
        })
        .collect();
    (
        api_gateway::router(ledger.into_shared(), None, None),
        events,
    )
}

async fn import(app: &Router, content_type: &str, body: String) -> (StatusCode, Value) {
    let request = Request::builder()
        .method(Method::POST)
        .uri("/api/v1/events/import")
        .header(header::CONTENT_TYPE, content_type)
        .body(Body::from(body))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

#[tokio::test]
async fn import_takes_json_and_stops_at_the_first_refusal() {
    let (app, mut events) = import_fixture();
    events.push(events[0].clone());
    let body = serde_json::to_string(&events).unwrap();
    let (status, report) = import(&app, "application/json", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(report["imported"], 2);
    assert!(report["error"].as_str().unwrap().starts_with("Event 3:"));
}

#[tokio::test]
async fn import_takes_csv_and_a_broken_row_imports_nothing() {
    let (app, events) = import_fixture();
    let mut csv = "batch_id,step_index,step_name,location,previous_hash,event_hash,\
        timestamp_utc,co2_emissions_kg,true_cost_cents,sensor_source,mass_kg,\
        issuer_pubkey,signature\n"
        .to_owned();
    for e in &events {
        writeln!(
            csv,
            "{},{},\"{}\",{},{},{},{},{},{},{},,{},{}",
            e.batch_id,
            e.step_index,
            e.step_name,
            e.location,
            e.previous_hash,
            e.event_hash,
            e.timestamp_utc,
            e.co2_emissions_kg,
            e.true_cost_cents,
            e.sensor_source,
            e.issuer_pubkey,
            e.signature
        )
        .unwrap();
    }

    let broken = format!("{csv}AT-TIMBER-2026-01,x\n");
    let (status, report) = import(&app, "text/csv", broken).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(report["imported"], 0);

    let (status, report) = import(&app, "text/csv; charset=utf-8", csv).await;
    assert_eq!(status, StatusCode::CREATED, "{report}");
    assert_eq!(report["imported"], 2);
}

/// Every operation in `docs/openapi.json` exists on the router.
#[tokio::test]
async fn documented_operations_are_routed() {
    let spec: Value = serde_json::from_str(include_str!("../../../../docs/openapi.json")).unwrap();
    let key = SigningKey::from_bytes(&[3; 32]);
    let ledger = LedgerState::in_memory().unwrap().into_shared();
    let app = api_gateway::router(ledger, Some(key), Some(TOKEN.to_owned()));
    let mut operations = 0;
    for (path, item) in spec["paths"].as_object().unwrap() {
        let uri = path.replace("{id}", "AT-TIMBER-2026-01");
        for (name, method) in [("get", Method::GET), ("post", Method::POST)] {
            let request = Request::builder()
                .method(method)
                .uri(&uri)
                .header(header::AUTHORIZATION, format!("Bearer {TOKEN}"))
                .body(Body::empty())
                .unwrap();
            let status = app.clone().oneshot(request).await.unwrap().status();
            if item.get(name).is_some() {
                operations += 1;
                assert!(
                    status != StatusCode::NOT_FOUND && status != StatusCode::METHOD_NOT_ALLOWED,
                    "{name} {path}: {status}"
                );
            } else {
                assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{name} {path}");
            }
        }
    }
    assert_eq!(operations, 9);
}
