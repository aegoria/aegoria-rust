// the one path from log lines to a report, shared by the api, the command line and streaming

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::time::Instant;

use chrono::{Datelike, Duration, Month};
use uuid::Uuid;

use crate::analyzer::Analyzer;
use crate::analyzer::behavior_engine::BehaviorEngine;
use crate::collector::hosts::Hosts;
use crate::core::telemetry_event::TelemetryEvent;
use crate::parser::access::parse_access;
use crate::parser::audit::{AuditParser, is_audit};
use crate::parser::auth_parser::AuthParser;
use crate::parser::header::{Header, parse_header, strip_priority};
use crate::parser::log_parser::LogParser;
use crate::reports::recommendation_engine::RecommendationEngine;
use crate::reports::report_builder::SecurityReport;
use crate::risk::scoring_engine::ScoringEngine;
use crate::threat_intel::intel_engine::IntelEngine;

// parses the lines of one source, whatever format each has. event ids are derived from the line itself, so
// scanning the same log twice gives the same ids and downstream storage can skip what it already has
pub struct LineParser {
    device_id: String,
    auth: AuthParser,
    generic: LogParser,
    audit: AuditParser,
    // identical lines within one second are separate events and need separate ids
    seen: HashMap<Uuid, u32>,
}

impl LineParser {
    pub fn new(device_id: &str) -> Self {
        Self {
            device_id: device_id.into(),
            auth: AuthParser::new(device_id.into()),
            generic: LogParser::new(device_id.into()),
            audit: AuditParser::new(device_id.into()),
            seen: HashMap::new(),
        }
    }

    // auditd writes several lines for one event, which comes back with the last of them
    pub fn parse(&mut self, line: &str) -> Option<TelemetryEvent> {
        let line = line.trim();
        let event = if is_audit(line) {
            self.audit.add("", line)
        } else if let Ok(header) = parse_header(line) {
            self.syslog(&header, line)
        } else {
            parse_access(line, &self.device_id)
        };
        event.map(|event| self.with_id(event))
    }

    // at the end of a file, what still waits for another line
    pub fn finish(&mut self) -> Vec<TelemetryEvent> {
        let open = self.audit.finish();
        open.into_iter().map(|event| self.with_id(event)).collect()
    }

    fn syslog(&mut self, header: &Header, line: &str) -> Option<TelemetryEvent> {
        // web servers and auditd can send their logs to syslog
        if is_audit(header.message) {
            return self.audit.add(header.hostname, header.message);
        }
        if let Some(mut event) = parse_access(header.message, &self.device_id) {
            event.hostname = header.hostname.into();
            event.process_name = Some(header.process.into());
            event.process_id = header.pid;
            event.raw_log = line.into();
            return Some(event);
        }
        Some(self.auth.read(header, line).unwrap_or_else(|| self.generic.read(header, line)))
    }

    fn with_id(&mut self, mut event: TelemetryEvent) -> TelemetryEvent {
        let base = Uuid::new_v5(&Uuid::NAMESPACE_OID, event.raw_log.as_bytes());
        let repeat = self.seen.entry(base).or_default();
        event.id = match *repeat {
            0 => base,
            n => Uuid::new_v5(&base, &n.to_be_bytes()),
        };
        *repeat += 1;
        event.make_safe();
        event
    }

    // forget old lines, for long running streams
    pub fn retain(&mut self, live: &HashSet<Uuid>) {
        self.seen.retain(|id, _| live.contains(id));
    }
}

pub fn parse_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    device_id: &str,
) -> Vec<TelemetryEvent> {
    let mut parser = LineParser::new(device_id);
    let mut events: Vec<_> = lines.filter_map(|line| parser.parse(line)).collect();
    events.extend(parser.finish());
    settle_years(&mut events);
    events
}

// only classic syslog starts with the month and leaves the year out
fn has_year(raw: &str) -> bool {
    let first = strip_priority(raw).split(' ').next().unwrap_or_default();
    first.parse::<Month>().is_err()
}

// for an archived log whose year is known: moves the lines without a year so the newest is in it
pub fn set_year(events: &mut [TelemetryEvent], year: i32) {
    let Some(newest) = events.iter().filter(|e| !has_year(&e.raw_log)).map(|e| e.timestamp).max()
    else {
        return;
    };
    let shift = year - newest.year();
    for event in events.iter_mut().filter(|e| !has_year(&e.raw_log)) {
        if let Some(moved) = event.timestamp.with_year(event.timestamp.year() + shift) {
            event.timestamp = moved;
        }
    }
}

// classic syslog lines carry no year, so each is placed in the past year on its own. in an old log
// that tears the file apart: read on dec 14, dec 12 is this year and dec 15 the last. lines are
// written in order, so none can be a year ahead of the one after it
fn settle_years(events: &mut [TelemetryEvent]) {
    for i in (1..events.len()).rev() {
        let next = events[i].timestamp;
        let event = &mut events[i - 1];
        // half a year, so that a clock set back a little does not count
        while !has_year(&event.raw_log) && event.timestamp - next > Duration::days(180) {
            let Some(earlier) = event.timestamp.with_year(event.timestamp.year() - 1) else {
                break;
            };
            event.timestamp = earlier;
        }
    }
}

// many systems write auth lines to both syslog and auth.log. the same line has the same id in each,
// so every source is parsed on its own and duplicates are dropped here. host is for logs that name none
pub fn merge(
    mut sources: Vec<(PathBuf, Vec<TelemetryEvent>)>,
    host: Option<&str>,
) -> Vec<TelemetryEvent> {
    let mut hosts = Hosts::new(host);
    for (path, events) in &sources {
        hosts.learn(path, events);
    }
    for (path, events) in &mut sources {
        if events.iter().any(|e| e.hostname.is_empty()) {
            let host = hosts.of(path);
            let nameless = events.iter_mut().filter(|e| e.hostname.is_empty());
            nameless.for_each(|e| e.hostname.clone_from(&host));
        }
    }
    let mut seen = HashSet::new();
    let mut events: Vec<TelemetryEvent> =
        sources.into_iter().flat_map(|(_, events)| events).filter(|e| seen.insert(e.id)).collect();
    events.sort_by_key(|e| e.timestamp);
    events
}

pub fn analyze(
    events: &mut [TelemetryEvent],
    intel: &IntelEngine,
    started: Instant,
) -> SecurityReport {
    intel.enrich_batch(events);
    let analysis = BehaviorEngine.analyze(events);
    let risk = ScoringEngine.score(&analysis);
    let recommendations = RecommendationEngine.generate(&analysis);
    SecurityReport::build_with_latency(
        &risk,
        &analysis,
        events,
        recommendations,
        started.elapsed().as_millis(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::telemetry_event::EventType;

    const LINE: &str =
        "Mar 10 10:00:00 web sshd[5]: Failed password for root from 9.9.9.9 port 22 ssh2";

    #[test]
    fn ids_are_repeatable_but_unique() {
        let a = parse_lines([LINE, LINE].into_iter(), "t");
        let b = parse_lines([LINE, LINE].into_iter(), "t");
        assert_ne!(a[0].id, a[1].id);
        assert_eq!(a[0].id, b[0].id);
        assert_eq!(a[1].id, b[1].id);
    }

    #[test]
    fn an_old_log_stays_in_one_piece() {
        let day = |days: i64| {
            let t = chrono::Utc::now() + Duration::days(days);
            format!(
                "{} web sshd[5]: Failed password for root from 9.9.9.9 port 22 ssh2",
                t.format("%b %e 10:00:00")
            )
        };
        // the second line can only be from last year, so the first one is too
        let lines = [day(-3), day(5)];
        let events = parse_lines(lines.iter().map(String::as_str), "t");
        assert_eq!((events[1].timestamp - events[0].timestamp).num_days(), 8);
    }

    #[test]
    fn a_known_year_can_be_given() {
        let lines = [
            "Dec 30 10:00:00 web cron[1]: a",
            "Jan  2 10:00:00 web cron[1]: b",
            "2026-03-10T10:00:00Z web cron[1]: c",
        ];
        let mut events = parse_lines(lines.into_iter(), "t");
        set_year(&mut events, 2014);
        let years: Vec<i32> = events.iter().map(|e| e.timestamp.year()).collect();
        assert_eq!(years, [2013, 2014, 2026]);
        assert!(has_year("<34>1 2026-03-10T10:00:00Z web"));
        assert!(has_year("<34>2026-03-10T10:00:00Z web"));
        assert!(!has_year("<34>Mar 10 10:00:00 web") && !has_year("Mar 10 10:00:00 web"));
        // the name of a site can start like a month
        assert!(has_year("mar.example.org:80 9.9.9.9 - - ["));
    }

    #[test]
    fn a_line_in_two_files_counts_once() {
        let log = |path: &str| (path.into(), parse_lines([LINE].into_iter(), "t"));
        assert_eq!(merge(vec![log("syslog"), log("auth.log")], None).len(), 1);
    }

    #[test]
    fn requests_belong_to_a_machine() {
        let request = r#"9.9.9.9 - - [10/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-""#;
        let logs = [("auth.log", LINE), ("nginx/access.log", request)]
            .map(|(path, line)| (path.into(), parse_lines([line].into_iter(), "t")));
        let events = merge(logs.into(), None);
        assert!(events.len() == 2 && events.iter().all(|e| e.hostname == "web"));
        // through syslog it comes with a name
        let sent = format!("Mar 10 10:00:00 shop nginx: {request}");
        let event = &parse_lines([sent.as_str()].into_iter(), "t")[0];
        assert_eq!((event.hostname.as_str(), event.event_type), ("shop", EventType::WebRequest));
        assert_eq!(event.raw_log, sent);
    }

    #[test]
    fn auditd_can_write_to_syslog() {
        let lines = [
            "Mar 10 10:00:00 web audispd: node=db type=SYSCALL msg=audit(1773136800.123:9): uid=33 comm=\"id\"",
            "Mar 10 10:00:00 web audispd: node=db type=EXECVE msg=audit(1773136800.123:9): argc=1 a0=\"id\"",
            "Mar 10 10:00:00 web audispd: node=db type=CWD msg=audit(1773136800.123:9): cwd=\"/\"",
            // an application may begin its messages in a similar way
            "Mar 10 10:00:00 web app[1]: type=order id=7",
        ];
        let [started, order] = parse_lines(lines.into_iter(), "t").try_into().unwrap();
        assert_eq!(started.command.as_deref(), Some("id"));
        // whoever writes to syslog could claim to be another machine
        assert_eq!(started.hostname, "web");
        assert_eq!(order.message, "type=order id=7");
    }
}
