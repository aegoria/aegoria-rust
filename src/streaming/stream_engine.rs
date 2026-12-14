use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout_at};
use tracing::info;
use uuid::Uuid;

use crate::api::server::ReportStore;
use crate::core::telemetry_event::{Severity, TelemetryEvent};
use crate::engine::{self, LineParser};
use crate::reports::report_builder::{ReportMode, SecurityReport};
use crate::threat_intel::intel_engine::IntelEngine;

use super::log_watcher;

const BATCH_SIZE: usize = 500;
const BATCH_TIMEOUT: Duration = Duration::from_millis(1000);
// routine events only matter for context, anything louder is kept as long as possible so that a
// slow attack stays visible from its first step
const MAX_QUIET: usize = 5_000;
const MAX_LOUD: usize = 20_000;

#[derive(Default)]
pub struct StreamState {
    tasks: Vec<JoinHandle<()>>,
}

impl StreamState {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_running(&self) -> bool {
        !self.tasks.is_empty()
    }

    // false when a stream was already running
    pub fn start(
        &mut self,
        paths: &[&Path],
        intel: Arc<IntelEngine>,
        reports: ReportStore,
    ) -> bool {
        if self.is_running() {
            return false;
        }
        let (tx, rx) = mpsc::channel::<String>(4096);
        for path in paths {
            self.tasks.push(log_watcher::spawn_watcher(path, tx.clone()));
        }
        self.tasks.push(tokio::spawn(process_stream(rx, intel, reports)));
        info!("streaming started");
        true
    }

    pub fn stop(&mut self) {
        for task in self.tasks.drain(..) {
            task.abort();
        }
        info!("streaming stopped");
    }
}

// everything seen in this session, up to the limits above. each batch re-analyzes the whole window,
// so an attack spread over many batches is still seen as one
pub struct Window {
    parser: LineParser,
    events: Vec<TelemetryEvent>,
    report_id: Uuid,
    revision: u64,
}

impl Default for Window {
    fn default() -> Self {
        Self::new()
    }
}

impl Window {
    pub fn new() -> Self {
        Self {
            parser: LineParser::new("aegoria-stream"),
            events: Vec::new(),
            report_id: Uuid::new_v4(),
            revision: 0,
        }
    }

    // none when no line could be parsed
    pub fn update(&mut self, lines: &[String], intel: &IntelEngine) -> Option<SecurityReport> {
        let started = Instant::now();
        let before = self.events.len();
        for line in lines {
            self.events.extend(self.parser.parse(line));
        }
        if self.events.len() == before {
            return None;
        }
        self.trim();
        let mut report = engine::analyze(&mut self.events, intel, started);
        self.revision += 1;
        report.report_id = self.report_id;
        report.revision = self.revision;
        report.mode = ReportMode::Stream;
        Some(report)
    }

    fn trim(&mut self) {
        let quiet = self.events.iter().filter(|e| e.severity == Severity::Info).count();
        let mut drop_quiet = quiet.saturating_sub(MAX_QUIET);
        let mut drop_loud = (self.events.len() - quiet).saturating_sub(MAX_LOUD);
        if drop_quiet == 0 && drop_loud == 0 {
            return;
        }
        // oldest first
        self.events.retain(|e| {
            let left = if e.severity == Severity::Info { &mut drop_quiet } else { &mut drop_loud };
            let keep = *left == 0;
            *left = left.saturating_sub(1);
            keep
        });
        let live: HashSet<Uuid> = self.events.iter().map(|e| e.id).collect();
        self.parser.retain(&live);
    }
}

async fn process_stream(
    mut rx: mpsc::Receiver<String>,
    intel: Arc<IntelEngine>,
    reports: ReportStore,
) {
    let mut window = Window::new();
    // sleeps until there is something to do, then gathers a short batch
    while let Some(first) = rx.recv().await {
        let mut batch = vec![first];
        let deadline = tokio::time::Instant::now() + BATCH_TIMEOUT;
        while batch.len() < BATCH_SIZE {
            match timeout_at(deadline, rx.recv()).await {
                Ok(Some(line)) => batch.push(line),
                _ => break,
            }
        }
        if let Some(report) = window.update(&batch, &intel) {
            info!("stream: {} new lines, risk {}", batch.len(), report.risk_score);
            reports.publish(report);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fail(i: u32) -> String {
        format!(
            "Mar 10 10:00:0{i} web sshd[{i}]: Failed password for root from 9.9.9.9 port 1 ssh2"
        )
    }

    #[test]
    fn an_attack_split_over_batches_is_one_incident() {
        let intel = IntelEngine::new();
        let mut window = Window::new();
        let first = window.update(&[fail(0), fail(1), fail(2)], &intel).unwrap();
        assert!(first.incidents.is_empty());
        let second = window.update(&[fail(3), fail(4)], &intel).unwrap();
        assert_eq!(second.incidents.len(), 1);
        assert_eq!(second.report_id, first.report_id);
        assert_eq!((first.revision, second.revision), (1, 2));
        assert!(window.update(&["garbage".into()], &intel).is_none());
    }

    #[test]
    fn noise_cannot_push_out_an_attack() {
        let intel = IntelEngine::new();
        let mut window = Window::new();
        window.update(&(0..6).map(fail).collect::<Vec<_>>(), &intel);
        let noise: Vec<String> = (0..MAX_QUIET + 500)
            .map(|i| format!("Mar 10 11:00:00 web cron[{i}]: job completed"))
            .collect();
        let report = window.update(&noise, &intel).unwrap();
        assert_eq!(report.events_processed, MAX_QUIET + 6);
        assert_eq!(report.incidents.len(), 1);
    }
}
