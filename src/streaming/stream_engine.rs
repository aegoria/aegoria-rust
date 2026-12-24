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
// slow attack stays visible from its first step. a flood of very long lines fills them sooner
const QUIET: Room = Room { events: 5_000, bytes: 16 * 1024 * 1024 };
const LOUD: Room = Room { events: 20_000, bytes: 64 * 1024 * 1024 };

#[derive(Clone, Copy)]
struct Room {
    events: usize,
    bytes: usize,
}

impl Room {
    // false from the first event on that does not fit
    fn admit(&mut self, event: &TelemetryEvent) -> bool {
        let command = event.command.as_ref().map_or(0, String::len);
        let size = event.raw_log.len() + event.message.len() + command;
        let fits = self.events > 0 && self.bytes >= size;
        *self = match fits {
            true => Room { events: self.events - 1, bytes: self.bytes - size },
            false => Room { events: 0, bytes: 0 },
        };
        fits
    }
}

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
        let (tx, rx) = mpsc::channel::<String>(1_000);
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
        let (mut quiet, mut loud) = (QUIET, LOUD);
        // from the newest back, so what does not fit is the oldest
        let fits: Vec<bool> = self
            .events
            .iter()
            .rev()
            .map(|e| if e.severity == Severity::Info { &mut quiet } else { &mut loud }.admit(e))
            .collect();
        if fits.iter().all(|fits| *fits) {
            return;
        }
        let mut fits = fits.into_iter().rev();
        self.events.retain(|_| fits.next().unwrap_or(false));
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
        let noise: Vec<String> = (0..QUIET.events + 500)
            .map(|i| format!("Mar 10 11:00:00 web cron[{i}]: job completed"))
            .collect();
        let report = window.update(&noise, &intel).unwrap();
        assert_eq!(report.events_processed, QUIET.events + 6);
        assert_eq!(report.incidents.len(), 1);
    }

    #[test]
    fn long_lines_fill_the_window_sooner() {
        let mut window = Window::new();
        let long: Vec<String> = (0..300)
            .map(|i| format!("Mar 10 11:00:00 web app[{i}]: {}", "a".repeat(60_000)))
            .collect();
        window.update(&long, &IntelEngine::new());
        assert!(window.events.len() < 280, "{} events kept", window.events.len());
        // the newest ones
        assert_eq!(window.events.last().unwrap().process_id, Some(299));
    }
}
