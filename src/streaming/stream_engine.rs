use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tokio::time::{Duration, timeout_at};
use tracing::info;
use uuid::Uuid;

use crate::api::server::ReportStore;
use crate::collector::hosts::Hosts;
use crate::collector::read_tail;
use crate::core::telemetry_event::{Severity, TelemetryEvent};
use crate::engine::{self, LineParser, Sources};
use crate::reports::report_builder::{ReportMode, SecurityReport};
use crate::threat_intel::intel_engine::IntelEngine;
use crate::utils::config::Config;

use super::log_watcher;

const BATCH_SIZE: usize = 500;
const BATCH_TIMEOUT: Duration = Duration::from_millis(1000);
// routine events only matter for context, anything louder is kept as long as possible so that a
// slow attack stays visible from its first step. a flood of very long lines fills them sooner.
// each kind of log has its own room for the routine, or the visitors of a website would push out all the rest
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
        let request = event.request.as_ref().map_or(0, |r| r.target.len() + r.agent.len());
        let size = event.raw_log.len() + event.message.len() + command + request;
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
        config: &Config,
        intel: Arc<IntelEngine>,
        reports: ReportStore,
    ) -> bool {
        if self.is_running() {
            return false;
        }
        let (tx, rx) = mpsc::channel(1_000);
        let logs: Vec<PathBuf> = config.logs().into_iter().map(PathBuf::from).collect();
        for (log, path) in logs.iter().enumerate() {
            self.tasks.push(log_watcher::spawn_watcher(path, log, tx.clone()));
        }
        let host = config.log_host.clone();
        self.tasks.push(tokio::spawn(async move {
            // what is in the logs already is not analyzed, but says which machine they are from
            let read = tokio::task::spawn_blocking(move || Window::new(logs, host.as_deref()));
            if let Ok(window) = read.await {
                process_stream(rx, window, intel, reports).await;
            }
        }));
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
    logs: Vec<Log>,
    sources: Sources,
    hosts: Hosts,
    events: Vec<TelemetryEvent>,
    report_id: Uuid,
    revision: u64,
}

struct Log {
    path: PathBuf,
    parser: LineParser,
    // the machine it is from, once a line did not say so. it stays, or incidents would change their ids
    host: Option<String>,
}

impl Window {
    pub fn new(logs: Vec<PathBuf>, host: Option<&str>) -> Self {
        let mut hosts = Hosts::new(host);
        for path in &logs {
            let lines = read_tail(path, 1_000).unwrap_or_default();
            hosts.learn(path, &engine::parse_lines(lines.iter().map(String::as_str), ""));
        }
        let log = |path| Log { path, parser: LineParser::new("aegoria-stream"), host: None };
        Self {
            logs: logs.into_iter().map(log).collect(),
            sources: Sources::default(),
            hosts,
            events: Vec::new(),
            report_id: Uuid::new_v4(),
            revision: 0,
        }
    }

    // lines with the number of the log they are from. none when no line could be parsed
    pub fn update(
        &mut self,
        lines: &[(usize, String)],
        intel: &IntelEngine,
    ) -> Option<SecurityReport> {
        let started = Instant::now();
        let mut batch = Vec::new();
        for (number, line) in lines {
            let log = &mut self.logs[*number];
            let Some(mut event) = log.parser.parse(line) else { continue };
            if event.hostname.is_empty() {
                let host = log.host.get_or_insert_with(|| self.hosts.of(&log.path));
                event.hostname.clone_from(host);
            } else {
                self.hosts.learn(&log.path, std::slice::from_ref(&event));
            }
            batch.push((*number, event));
        }
        if !self.sources.add(&mut self.events, batch) {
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
        let (mut quiet, mut loud) = (HashMap::new(), LOUD);
        // from the newest back, so what does not fit is the oldest
        let fits: Vec<bool> = self
            .events
            .iter()
            .rev()
            .map(|e| match e.severity {
                Severity::Info => quiet.entry(e.source).or_insert(QUIET).admit(e),
                _ => loud.admit(e),
            })
            .collect();
        if fits.iter().all(|fits| *fits) {
            return;
        }
        let mut fits = fits.into_iter().rev();
        self.events.retain(|_| fits.next().unwrap_or(false));
        let live: HashSet<Uuid> = self.events.iter().map(|e| e.id).collect();
        self.logs.iter_mut().for_each(|log| log.parser.retain(&live));
        self.sources.retain(&self.events);
    }
}

async fn process_stream(
    mut rx: mpsc::Receiver<(usize, String)>,
    mut window: Window,
    intel: Arc<IntelEngine>,
    reports: ReportStore,
) {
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

    type Line = (usize, String);

    fn window() -> Window {
        Window::new(vec!["logs/auth.log".into(), "logs/nginx/access.log".into()], None)
    }

    fn fail(i: u32) -> Line {
        (
            0,
            format!(
                "Mar 10 10:00:0{i} web sshd[{i}]: Failed password for root from 9.9.9.9 port 1 ssh2"
            ),
        )
    }

    #[test]
    fn an_attack_split_over_batches_is_one_incident() {
        let intel = IntelEngine::new();
        let mut window = window();
        let first = window.update(&[fail(0), fail(1), fail(2)], &intel).unwrap();
        assert!(first.incidents.is_empty());
        let second = window.update(&[fail(3), fail(4)], &intel).unwrap();
        assert_eq!(second.incidents.len(), 1);
        assert_eq!(second.report_id, first.report_id);
        assert_eq!((first.revision, second.revision), (1, 2));
        assert!(window.update(&[(0, "garbage".into())], &intel).is_none());
    }

    #[test]
    fn a_line_in_two_logs_counts_once() {
        let intel = IntelEngine::new();
        let mut window = Window::new(vec!["syslog".into(), "auth.log".into()], None);
        let both = |i: u32| [fail(i), (1, fail(i).1)];
        let first = window.update(&[both(0), both(1)].concat(), &intel).unwrap();
        assert_eq!(first.events_processed, 2);
        // the other log can also come a little later
        assert!(window.update(&[fail(2)], &intel).is_some());
        assert!(window.update(&[(1, fail(2).1)], &intel).is_none());
    }

    #[test]
    fn a_log_without_names_keeps_the_host_it_got_first() {
        let intel = IntelEngine::new();
        let mut window = window();
        let request = |i: u32| {
            (1, format!(r#"9.9.9.9 - - [10/Mar/2026:10:00:0{i} +0000] "GET / HTTP/1.1" 200 5"#))
        };
        window.update(&[fail(0), request(1)], &intel);
        // somebody logs under another name later on
        let other = (0, fail(2).1.replace(" web ", " elsewhere "));
        window.update(&[other, request(3)], &intel);
        let hosts: Vec<&str> = window.events.iter().map(|e| e.hostname.as_str()).collect();
        assert_eq!(hosts, ["web", "web", "elsewhere", "web"]);
    }

    #[test]
    fn noise_cannot_push_out_an_attack() {
        let intel = IntelEngine::new();
        let mut window = window();
        window.update(&(0..6).map(fail).collect::<Vec<_>>(), &intel);
        let noise: Vec<Line> = (0..QUIET.events + 500)
            .map(|i| (0, format!("Mar 10 11:00:00 web cron[{i}]: job completed")))
            .collect();
        let report = window.update(&noise, &intel).unwrap();
        assert_eq!(report.events_processed, QUIET.events + 6);
        // and visitors of a website push out nothing but each other
        let visits: Vec<Line> = (0..QUIET.events + 500)
            .map(|i| {
                (
                    1,
                    format!(
                        r#"8.8.4.4 - - [10/Mar/2026:11:00:00 +0000] "GET /{i} HTTP/1.1" 200 5"#
                    ),
                )
            })
            .collect();
        let report = window.update(&visits, &intel).unwrap();
        assert_eq!(report.events_processed, 2 * QUIET.events + 6);
        assert_eq!(report.incidents.len(), 1);
    }

    #[test]
    fn long_lines_fill_the_window_sooner() {
        let mut window = window();
        let long: Vec<Line> = (0..300)
            .map(|i| (0, format!("Mar 10 11:00:00 web app[{i}]: {}", "a".repeat(60_000))))
            .collect();
        window.update(&long, &IntelEngine::new());
        assert!(window.events.len() < 280, "{} events kept", window.events.len());
        // the newest ones
        assert_eq!(window.events.last().unwrap().process_id, Some(299));
    }
}
