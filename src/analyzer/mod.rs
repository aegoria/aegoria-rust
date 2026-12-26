pub mod behavior_engine;
pub mod timeline;

use serde::{Deserialize, Serialize};

use crate::core::telemetry_event::TelemetryEvent;
use crate::detect::finding::Finding;
use crate::detect::incident::Incident;

// behavioral analysis output. findings and incidents carry the detail, the rest is an overview
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AnalysisResult {
    pub failed_logins: u32,
    pub privilege_escalations: u32,
    pub suspicious_processes: Vec<String>,
    pub network_anomalies: Vec<String>,
    pub correlation_findings: Vec<String>,
    pub findings: Vec<Finding>,
    pub findings_left_out: usize,
    pub incidents: Vec<Incident>,
}

// analysis engine trait
pub trait Analyzer {
    // before is what was found earlier, in a log that has grown since
    fn analyze(&self, events: &[TelemetryEvent], before: Vec<Finding>) -> AnalysisResult;
}
