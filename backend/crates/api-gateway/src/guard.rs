//! Protection in front of the routes: a request rate per client and no writes
//! from web pages. Neither replaces authentication.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};

const WINDOW: Duration = Duration::from_secs(10);
/// Bounds the memory one window can take.
const MAX_CLIENTS: usize = 10_000;

/// Fixed window counter per client address.
#[derive(Debug)]
struct Limiter {
    limit: u32,
    window: Mutex<(Instant, HashMap<IpAddr, u32>)>,
}

impl Limiter {
    fn new(limit: u32, now: Instant) -> Self {
        Self {
            limit,
            window: Mutex::new((now, HashMap::new())),
        }
    }

    fn allow(&self, client: IpAddr, now: Instant) -> bool {
        let mut window = self.window.lock().unwrap_or_else(PoisonError::into_inner);
        let (start, counts) = &mut *window;
        if now.saturating_duration_since(*start) >= WINDOW {
            *start = now;
            counts.clear();
        }
        if counts.len() >= MAX_CLIENTS && !counts.contains_key(&client) {
            return false;
        }
        let count = counts.entry(client).or_default();
        *count = count.saturating_add(1);
        *count <= self.limit
    }
}

async fn limit_rate(State(limiter): State<Arc<Limiter>>, request: Request, next: Next) -> Response {
    // Without connection info (tests) all requests count as one client.
    let client = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |info| info.0.ip());
    if limiter.allow(client, Instant::now()) {
        next.run(request).await
    } else {
        (
            StatusCode::TOO_MANY_REQUESTS,
            [(header::RETRY_AFTER, WINDOW.as_secs().to_string())],
        )
            .into_response()
    }
}

/// Allows every client `limit` requests in ten seconds; `0` switches it off.
pub fn rate_limited(router: Router, limit: u32) -> Router {
    if limit == 0 {
        return router;
    }
    let limiter = Arc::new(Limiter::new(limit, Instant::now()));
    router.layer(middleware::from_fn_with_state(limiter, limit_rate))
}

/// Browsers send `Origin` with every `POST`, the CLI and peers never do. There
/// is no web client that writes, so such a request is a foreign page at work.
pub(crate) async fn refuse_browser_writes(request: Request, next: Next) -> Response {
    let reads = matches!(*request.method(), Method::GET | Method::HEAD);
    if !reads && request.headers().contains_key(header::ORIGIN) {
        return StatusCode::FORBIDDEN.into_response();
    }
    next.run(request).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_client_has_its_own_window() {
        let start = Instant::now();
        let limiter = Limiter::new(1, start);
        let [a, b] = [1, 2].map(|n| IpAddr::V4(Ipv4Addr::new(10, 0, 0, n)));
        assert!(limiter.allow(a, start));
        assert!(!limiter.allow(a, start));
        assert!(limiter.allow(b, start));
        assert!(limiter.allow(a, start + WINDOW));
    }
}
