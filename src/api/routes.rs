use std::path::Path;
use std::time::Instant;

use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use serde::Serialize;
use tracing::{info, warn};

use super::server::AppState;
use crate::analyzer::Analyzer;
use crate::analyzer::behavior_engine::BehaviorEngine;
use crate::analyzer::timeline::AttackTimeline;
use crate::collector::Collector;
use crate::collector::authlog_reader::AuthLogReader;
use crate::collector::syslog_reader::SyslogReader;
use crate::core::telemetry_event::TelemetryEvent;
use crate::parser::Parser;
use crate::parser::auth_parser::AuthParser;
use crate::parser::log_parser::LogParser;
use crate::reports::recommendation_engine::RecommendationEngine;
use crate::reports::report_builder::SecurityReport;
use crate::risk::scoring_engine::ScoringEngine;
use crate::threat_intel::intel_engine::IntelEngine;

// enhanced health check with service info
pub async fn health() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "status": "ok",
        "service": "aegoria-telemetry-engine",
        "version": env!("CARGO_PKG_VERSION"),
        "runtime": "tokio",
        "framework": "axum"
    }))
}

// api documentation endpoint
pub async fn docs() -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "service": "aegoria telemetry engine",
        "version": env!("CARGO_PKG_VERSION"),
        "endpoints": [
            {
                "method": "GET",
                "path": "/health",
                "description": "service health check with version info"
            },
            {
                "method": "GET",
                "path": "/docs",
                "description": "api documentation"
            },
            {
                "method": "POST",
                "path": "/scan",
                "description": "trigger full pipeline scan of system logs"
            },
            {
                "method": "GET",
                "path": "/report",
                "description": "retrieve latest security report"
            },
            {
                "method": "GET",
                "path": "/timeline",
                "description": "retrieve attack timeline from latest report"
            },
            {
                "method": "POST",
                "path": "/stream/start",
                "description": "start real-time log streaming"
            },
            {
                "method": "POST",
                "path": "/stream/stop",
                "description": "stop real-time log streaming"
            }
        ]
    }))
}

pub async fn get_report(State(state): State<AppState>) -> Result<Json<SecurityReport>, StatusCode> {
    let report = state.report.read().await;
    match report.as_ref() {
        Some(r) => Ok(Json(r.clone())),
        None => Err(StatusCode::NOT_FOUND),
    }
}

#[derive(Serialize)]
pub struct ScanResponse {
    pub status: String,
    pub events_collected: usize,
    pub events_parsed: usize,
    pub events_analyzed: usize,
    pub risk_score: u32,
    pub risk_level: String,
    pub duration_ms: u128,
}

pub async fn post_scan(
    State(state): State<AppState>,
) -> Result<Json<ScanResponse>, (StatusCode, String)> {
    let start = Instant::now();
    info!("pipeline: scan triggered");

    let config = &state.config;
    let max_lines = config.max_scan_lines;
    let device_id = "aegoria-local".to_string();

    // stage 1: collect + parse syslog
    let mut all_events: Vec<TelemetryEvent> = Vec::new();
    let mut lines_collected: usize = 0;

    let syslog_path = Path::new(&config.syslog_path);
    if let Ok(lines) = SyslogReader.collect(syslog_path, max_lines) {
        lines_collected += lines.len();
        let parser = LogParser::new(device_id.clone());
        for line in &lines {
            if let Ok(event) = parser.parse(line) {
                all_events.push(event);
            }
        }
        info!(
            "pipeline: syslog collected {} lines, parsed {} events",
            lines.len(),
            all_events.len()
        );
    } else {
        warn!("pipeline: syslog collection failed, continuing");
    }

    // stage 2: collect + parse auth log
    let authlog_path = Path::new(&config.authlog_path);
    let pre_count = all_events.len();
    if let Ok(lines) = AuthLogReader.collect(authlog_path, max_lines) {
        lines_collected += lines.len();
        let parser = AuthParser::new(device_id.clone());
        for line in &lines {
            if let Ok(event) = parser.parse(line) {
                all_events.push(event);
            }
        }
        info!(
            "pipeline: auth log collected {} lines, parsed {} events",
            lines.len(),
            all_events.len() - pre_count
        );
    } else {
        warn!("pipeline: auth log collection failed, continuing");
    }

    let events_parsed = all_events.len();

    // stage 3: threat intelligence enrichment
    let intel = IntelEngine::default();
    intel.enrich_batch(&mut all_events);
    info!("pipeline: threat enrichment complete");

    // stage 4: behavioral analysis
    let analysis = BehaviorEngine.analyze(&all_events);
    let events_analyzed = events_parsed;
    info!(
        "pipeline: analysis complete: {} bursts, {} escalations, {} correlations",
        analysis.failed_logins,
        analysis.privilege_escalations,
        analysis.correlation_findings.len()
    );

    // stage 5: risk scoring
    let risk = ScoringEngine.score(&analysis);
    info!(
        "pipeline: risk score {} ({:?})",
        risk.total_score, risk.level
    );

    // stage 6: report generation
    let recommendations = RecommendationEngine.generate(&analysis);
    let duration_ms = start.elapsed().as_millis();
    let report = SecurityReport::build_with_latency(
        &risk,
        &analysis,
        &all_events,
        recommendations,
        duration_ms,
    );

    let risk_level_str = format!("{:?}", report.risk_level).to_lowercase();
    let risk_score_val = report.risk_score;

    {
        let mut stored = state.report.write().await;
        *stored = Some(report);
    }

    info!(
        "pipeline: scan complete: {} events in {}ms",
        events_parsed, duration_ms
    );

    Ok(Json(ScanResponse {
        status: "scan complete".into(),
        events_collected: lines_collected,
        events_parsed,
        events_analyzed,
        risk_score: risk_score_val,
        risk_level: risk_level_str,
        duration_ms,
    }))
}

// start real-time log streaming
pub async fn post_stream_start(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let config = &state.config;
    let syslog = std::path::Path::new(&config.syslog_path);
    let authlog = std::path::Path::new(&config.authlog_path);

    let mut stream = state.stream.write().await;
    stream.start(syslog, authlog, state.report.clone()).await;

    Ok(Json(serde_json::json!({ "status": "streaming started" })))
}

// stop real-time log streaming
pub async fn post_stream_stop(State(state): State<AppState>) -> Json<serde_json::Value> {
    let mut stream = state.stream.write().await;
    stream.stop().await;
    Json(serde_json::json!({ "status": "streaming stopped" }))
}

// get attack timeline from current report
pub async fn get_timeline(
    State(state): State<AppState>,
) -> Result<Json<AttackTimeline>, StatusCode> {
    let report = state.report.read().await;
    match report.as_ref() {
        Some(r) => Ok(Json(r.attack_timeline.clone())),
        None => Err(StatusCode::NOT_FOUND),
    }
}
