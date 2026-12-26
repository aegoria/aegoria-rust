use std::sync::Arc;

use axum::routing::{get, post};
use axum::{Router, middleware};
use tokio::sync::{Mutex, RwLock, watch};

use super::{guard, routes};
use crate::reports::report_builder::SecurityReport;
use crate::streaming::stream_engine::StreamState;
use crate::threat_intel::intel_engine::IntelEngine;
use crate::utils::config::Config;

// holds the latest report and lets requests wait for the next one
#[derive(Clone)]
pub struct ReportStore {
    tx: Arc<watch::Sender<Option<Arc<SecurityReport>>>>,
}

impl Default for ReportStore {
    fn default() -> Self {
        Self { tx: Arc::new(watch::Sender::new(None)) }
    }
}

impl ReportStore {
    pub fn publish(&self, report: SecurityReport) {
        self.tx.send_replace(Some(Arc::new(report)));
    }

    pub fn latest(&self) -> Option<Arc<SecurityReport>> {
        self.tx.borrow().clone()
    }

    // the first report that is not the one the caller already has
    pub async fn changed_from(&self, known: &str) -> Option<Arc<SecurityReport>> {
        let mut rx = self.tx.subscribe();
        let next = rx.wait_for(|r| r.as_ref().is_some_and(|r| version(r) != known)).await.ok()?;
        next.clone()
    }
}

// identifies one state of one report
pub fn version(report: &SecurityReport) -> String {
    format!("{}.{}", report.report_id, report.revision)
}

// shared state for axum handlers
#[derive(Clone)]
pub struct AppState {
    pub reports: ReportStore,
    pub config: Arc<Config>,
    pub intel: Arc<IntelEngine>,
    pub stream: Arc<RwLock<StreamState>>,
    // held while a scan runs. two at once would only need twice the memory
    pub scanning: Arc<Mutex<()>>,
}

impl AppState {
    // fails when a configured reputation list cannot be read: better at startup than silently
    pub fn new(config: Config) -> anyhow::Result<Self> {
        let intel = IntelEngine::with_list(config.intel_file.as_deref().map(std::path::Path::new))?;
        Ok(Self {
            reports: ReportStore::default(),
            config: Arc::new(config),
            intel: Arc::new(intel),
            stream: Arc::new(RwLock::new(StreamState::new())),
            scanning: Arc::default(),
        })
    }
}

pub fn router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(routes::health))
        .route("/docs", get(routes::docs))
        .route("/scan", post(routes::post_scan))
        .route("/report", get(routes::get_report))
        .route("/incidents", get(routes::get_incidents))
        .route("/findings", get(routes::get_findings))
        .route("/timeline", get(routes::get_timeline))
        .route("/stream/start", post(routes::post_stream_start))
        .route("/stream/stop", post(routes::post_stream_stop))
        .route("/stream/status", get(routes::get_stream_status))
        .layer(middleware::from_fn_with_state(state.clone(), guard::check))
        .with_state(state)
}
