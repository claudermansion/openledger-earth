//! Protection in front of the routes: a request rate per client, known host
//! names and the token of the administrative routes.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::Router;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{StatusCode, header};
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

/// One host usually owns a whole IPv6 /64, so that counts as one client.
fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// DNS rebinding points a public name at this node, which makes a foreign page
/// same-origin. Addresses and single-label names (`localhost`, compose
/// services) cannot be abused like that; other names have to be listed.
fn is_known_host(host: &str, allowed: &[String]) -> bool {
    let name = match host.strip_prefix('[') {
        Some(rest) => {
            return rest
                .split_once(']')
                .is_some_and(|(ip, _)| ip.parse::<Ipv6Addr>().is_ok());
        }
        None => host.split_once(':').map_or(host, |(name, _)| name),
    };
    name.parse::<Ipv4Addr>().is_ok()
        || !name.contains('.')
        || allowed.iter().any(|entry| entry.eq_ignore_ascii_case(name))
}

async fn check_host(
    State(allowed): State<Arc<[String]>>,
    request: Request,
    next: Next,
) -> Response {
    let known = request.headers().get(header::HOST).is_none_or(|host| {
        host.to_str()
            .is_ok_and(|host| is_known_host(host, &allowed))
    });
    if known {
        next.run(request).await
    } else {
        StatusCode::MISDIRECTED_REQUEST.into_response()
    }
}

async fn limit_rate(State(limiter): State<Arc<Limiter>>, request: Request, next: Next) -> Response {
    // Without connection info (tests) all requests count as one client.
    let client = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |info| {
            network(info.0.ip())
        });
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

/// What a node that listens on a socket adds to the router: every client gets
/// `limit` requests in ten seconds (`0` switches that off), and `Host` must be an
/// address, a single-label name or listed in `allowed_hosts`.
pub fn protected(router: Router, limit: u32, allowed_hosts: Vec<String>) -> Router {
    let allowed: Arc<[String]> = allowed_hosts.into();
    let router = router.layer(middleware::from_fn_with_state(allowed, check_host));
    if limit == 0 {
        return router;
    }
    let limiter = Arc::new(Limiter::new(limit, Instant::now()));
    router.layer(middleware::from_fn_with_state(limiter, limit_rate))
}

/// Shortest admin token the server accepts.
pub const MIN_ADMIN_TOKEN_CHARS: usize = 16;

/// Looks at every byte, so the response time does not tell how much matched.
fn same_secret(given: &[u8], expected: &[u8]) -> bool {
    given.len() == expected.len()
        && given
            .iter()
            .zip(expected)
            .fold(0_u8, |difference, (a, b)| difference | (a ^ b))
            == 0
}

/// Lets a request pass only with `Authorization: Bearer <token>`.
pub(crate) async fn require_token(
    State(token): State<Arc<str>>,
    request: Request,
    next: Next,
) -> Response {
    let authorized = request
        .headers()
        .get(header::AUTHORIZATION)
        .and_then(|value| value.as_bytes().strip_prefix(b"Bearer "))
        .is_some_and(|given| same_secret(given, token.as_bytes()));
    if authorized {
        next.run(request).await
    } else {
        (
            StatusCode::UNAUTHORIZED,
            [(header::WWW_AUTHENTICATE, "Bearer")],
        )
            .into_response()
    }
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

    #[test]
    fn an_ipv6_network_is_one_client() {
        let [a, b, other]: [IpAddr; 3] =
            ["2001:db8:0:1::1", "2001:db8:0:1:ffff::2", "2001:db8:0:2::1"]
                .map(|text| text.parse().unwrap());
        assert_eq!(network(a), network(b));
        assert_ne!(network(a), network(other));
        let mapped = "::ffff:10.0.0.1".parse().unwrap();
        assert_eq!(network(mapped), IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
    }

    #[test]
    fn rebound_names_are_unknown() {
        let allowed = ["ledger.example.org".to_owned()];
        for host in [
            "localhost:8080",
            "127.0.0.1",
            "[::1]:8080",
            "linz:8080",
            "Ledger.Example.org:443",
        ] {
            assert!(is_known_host(host, &allowed), "{host}");
        }
        for host in [
            "evil.example:8080",
            "127.0.0.1.evil.example",
            "[evil.example]",
        ] {
            assert!(!is_known_host(host, &allowed), "{host}");
        }
    }
}
