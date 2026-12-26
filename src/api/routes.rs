use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde_json::{Value, json};
use tracing::{info, warn};

use super::server::{AppState, version};
use crate::collector::read_tail;
use crate::collector::volume::{Volume, busiest};
use crate::engine;
use crate::reports::report_builder::SecurityReport;

// waiting requests are answered after at most this long, so proxies do not cut them off
const MAX_WAIT_SECS: u64 = 30;

const ENDPOINTS: &[(&str, &str, &str)] = &[
    ("GET", "/health", "service and stream status"),
    ("GET", "/docs", "this list"),
    ("POST", "/scan", "read the configured logs and build a new report"),
    ("GET", "/report", "latest report. ?after=<version>&wait=<seconds> waits for a newer one"),
    ("GET", "/incidents", "incidents of the latest report"),
    ("GET", "/findings", "findings of the latest report"),
    ("GET", "/timeline", "timeline of the latest report"),
    ("POST", "/stream/start", "follow the configured logs"),
    ("POST", "/stream/stop", "stop following"),
    ("GET", "/stream/status", "whether a stream is running and its latest version"),
];

type Failure = (StatusCode, Json<Value>);

fn failure(status: StatusCode, message: impl Into<String>) -> Failure {
    (status, Json(json!({ "error": message.into() })))
}

pub async fn health(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "aegoria-rust",
        "version": env!("CARGO_PKG_VERSION"),
        "streaming": state.stream.read().await.is_running(),
    }))
}

pub async fn docs() -> Json<Value> {
    let endpoints: Vec<Value> = ENDPOINTS
        .iter()
        .map(|(method, path, description)| json!({ "method": method, "path": path, "description": description }))
        .collect();
    Json(
        json!({ "service": "aegoria-rust", "version": env!("CARGO_PKG_VERSION"), "endpoints": endpoints }),
    )
}

pub async fn post_scan(State(state): State<AppState>) -> Result<Json<Value>, Failure> {
    let _one_at_a_time = state.scanning.lock().await;
    let started = Instant::now();
    let config = state.config.clone();
    let intel = state.intel.clone();

    // file reads and analysis are blocking work, keep them off the async threads
    let result = tokio::task::spawn_blocking(move || {
        let mut lines_collected = 0;
        let (mut sources, mut logs) = (Vec::new(), Vec::new());
        let mut unreadable = Vec::new();
        for path in config.logs() {
            match read_tail(path, config.max_scan_lines) {
                Ok(lines) => {
                    lines_collected += lines.len();
                    let events =
                        engine::parse_lines(lines.iter().map(String::as_str), "aegoria-local");
                    logs.push(Volume::of(path, lines.len(), &events));
                    sources.push((path.into(), events));
                }
                Err(e) => {
                    warn!("scan: {e:#}, continuing without it");
                    unreadable.push(path.display().to_string());
                }
            }
        }
        if sources.is_empty() {
            return None;
        }
        let mut events = engine::merge(sources, config.log_host.as_deref());
        let mut report = engine::analyze(&mut events, &intel, started);
        report.logs = busiest(logs);
        Some((lines_collected, unreadable, report))
    })
    .await
    .map_err(|_| failure(StatusCode::INTERNAL_SERVER_ERROR, "scan failed"))?;

    let Some((lines_collected, unreadable, report)) = result else {
        // an empty "all clear" report would hide that nothing was looked at
        return Err(failure(
            StatusCode::SERVICE_UNAVAILABLE,
            "none of the configured log files could be read, check AEGORIA_SYSLOG_PATH, AEGORIA_AUTHLOG_PATH and AEGORIA_EXTRA_LOGS",
        ));
    };
    info!("scan: {} events, risk {}", report.events_processed, report.risk_score);
    let response = json!({
        "status": "scan complete",
        "report_id": report.report_id,
        // a missing log must not look like a quiet one
        "unreadable": unreadable,
        "events_collected": lines_collected,
        "events_parsed": report.events_processed,
        "events_analyzed": report.events_processed,
        "incidents": report.incidents.len(),
        "risk_score": report.risk_score,
        "risk_level": report.risk_level,
        "duration_ms": started.elapsed().as_millis() as u64,
    });
    state.reports.publish(report);
    Ok(Json(response))
}

#[derive(Deserialize)]
pub struct ReportQuery {
    after: Option<String>,
    wait: Option<u64>,
}

fn with_version(report: &SecurityReport) -> Response {
    ([("x-report-version", version(report))], Json(report)).into_response()
}

pub async fn get_report(
    State(state): State<AppState>,
    Query(query): Query<ReportQuery>,
) -> Result<Response, Failure> {
    let Some(known) = query.after else {
        return latest(&state).map(|r| with_version(&r));
    };
    let wait = Duration::from_secs(query.wait.unwrap_or(0).min(MAX_WAIT_SECS));
    match tokio::time::timeout(wait, state.reports.changed_from(&known)).await {
        Ok(Some(report)) => Ok(with_version(&report)),
        _ => Ok(StatusCode::NO_CONTENT.into_response()),
    }
}

fn latest(state: &AppState) -> Result<Arc<SecurityReport>, Failure> {
    state.reports.latest().ok_or_else(|| {
        failure(StatusCode::NOT_FOUND, "no report yet, run a scan or start the stream")
    })
}

pub async fn get_incidents(State(state): State<AppState>) -> Result<Response, Failure> {
    latest(&state).map(|r| Json(&r.incidents).into_response())
}

pub async fn get_findings(State(state): State<AppState>) -> Result<Response, Failure> {
    latest(&state).map(|r| Json(&r.findings).into_response())
}

pub async fn get_timeline(State(state): State<AppState>) -> Result<Response, Failure> {
    latest(&state).map(|r| Json(&r.attack_timeline).into_response())
}

pub async fn post_stream_start(State(state): State<AppState>) -> Json<Value> {
    let mut stream = state.stream.write().await;
    let started = stream.start(&state.config, state.intel.clone(), state.reports.clone());
    let status = if started { "streaming started" } else { "already streaming" };
    Json(json!({ "status": status, "watching": state.config.logs() }))
}

pub async fn post_stream_stop(State(state): State<AppState>) -> Json<Value> {
    state.stream.write().await.stop();
    Json(json!({ "status": "streaming stopped" }))
}

pub async fn get_stream_status(State(state): State<AppState>) -> Json<Value> {
    Json(json!({
        "running": state.stream.read().await.is_running(),
        "version": state.reports.latest().map(|r| version(&r)),
    }))
}
