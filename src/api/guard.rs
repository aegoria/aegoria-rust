// who may talk to the engine. its answers hold everything the logs say about people and machines

use std::hint::black_box;
use std::net::IpAddr;

use anyhow::bail;
use axum::Json;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use super::server::AppState;

const ADVICE: &str = "set AEGORIA_SERVICE_TOKEN to one long random value for the engine, the ai service and the dashboard";

// without a token, the protection is that nobody else can connect
pub fn may_listen(on: IpAddr, token: Option<&str>) -> anyhow::Result<()> {
    if token.is_none() && !on.is_loopback() {
        bail!(
            "listening on {on} would let other machines read every report. {ADVICE}, \
             or leave AEGORIA_HOST at 127.0.0.1"
        );
    }
    Ok(())
}

pub async fn check(State(state): State<AppState>, request: Request, next: Next) -> Response {
    // says nothing about the logs, and health checks have no way to send a token
    if request.uri().path() == "/health" {
        return next.run(request).await;
    }
    let refused = match &state.config.service_token {
        Some(token) if !carries(request.headers(), token) => Some((
            StatusCode::UNAUTHORIZED,
            "the engine only answers requests that carry its service token",
        )),
        None if !from_this_machine(request.headers()) => Some((
            StatusCode::FORBIDDEN,
            "without a service token the engine only answers programs on this machine",
        )),
        _ => None,
    };
    match refused {
        Some((status, why)) => {
            (status, Json(json!({ "error": format!("{why}. {ADVICE}") }))).into_response()
        }
        None => next.run(request).await,
    }
}

fn carries(headers: &HeaderMap, token: &str) -> bool {
    let sent = headers.get(header::AUTHORIZATION).map(|value| value.as_bytes());
    let Some(sent) = sent.and_then(|value| value.strip_prefix(b"Bearer ")) else { return false };
    // looks at every byte, so the time it takes does not tell how much of a guess was right
    let differences =
        sent.iter().zip(token.as_bytes()).fold(0, |all, (a, b)| black_box(all | (a ^ b)));
    sent.len() == token.len() && differences == 0
}

// only this machine can connect, but a web page open in its browser can too. browsers name the page
// in origin when it sends something, and a page that points its own name at 127.0.0.1 to read the
// answers gives itself away in host
fn from_this_machine(headers: &HeaderMap) -> bool {
    let host = headers.get(header::HOST).map(|host| host.to_str().unwrap_or_default());
    !headers.contains_key(header::ORIGIN) && host.is_none_or(is_local)
}

fn is_local(host: &str) -> bool {
    let name = match host.strip_prefix('[') {
        Some(v6) => v6.split(']').next(),
        None => host.split(':').next(),
    };
    name.is_some_and(|name| {
        name.eq_ignore_ascii_case("localhost")
            || name.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_machines_only_with_a_token() {
        for (address, token, fine) in [
            ("127.0.0.1", None, true),
            ("::1", None, true),
            ("0.0.0.0", None, false),
            ("::", None, false),
            ("192.168.1.5", None, false),
            ("0.0.0.0", Some("a token"), true),
        ] {
            assert_eq!(may_listen(address.parse().unwrap(), token).is_ok(), fine, "{address}");
        }
    }

    #[test]
    fn knows_the_names_of_this_machine() {
        for host in
            ["localhost", "LOCALHOST:3000", "127.0.0.1:3000", "127.1.2.3", "[::1]:3000", "[::1]"]
        {
            assert!(is_local(host), "{host}");
        }
        for host in [
            "",
            "evil.example",
            "localhost.evil.example:3000",
            "127.0.0.1.evil.example",
            "10.0.0.5:3000",
            "[::2]",
            "::1",
        ] {
            assert!(!is_local(host), "{host}");
        }
    }
}
