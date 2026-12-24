// the one path from log lines to a report, shared by the api, the command line and streaming

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use chrono::{Datelike, Duration};
use uuid::Uuid;

use crate::analyzer::Analyzer;
use crate::analyzer::behavior_engine::BehaviorEngine;
use crate::core::telemetry_event::TelemetryEvent;
use crate::parser::Parser;
use crate::parser::auth_parser::AuthParser;
use crate::parser::log_parser::LogParser;
use crate::reports::recommendation_engine::RecommendationEngine;
use crate::reports::report_builder::SecurityReport;
use crate::risk::scoring_engine::ScoringEngine;
use crate::threat_intel::intel_engine::IntelEngine;

// parses the lines of one source. event ids are derived from the line itself, so scanning the same
// log twice gives the same ids and downstream storage can skip what it already has
pub struct LineParser {
    auth: AuthParser,
    generic: LogParser,
    // identical lines within one second are separate events and need separate ids
    seen: HashMap<Uuid, u32>,
}

impl LineParser {
    pub fn new(device_id: &str) -> Self {
        Self {
            auth: AuthParser::new(device_id.into()),
            generic: LogParser::new(device_id.into()),
            seen: HashMap::new(),
        }
    }

    pub fn parse(&mut self, line: &str) -> Option<TelemetryEvent> {
        let line = line.trim();
        let mut event = self.auth.parse(line).or_else(|_| self.generic.parse(line)).ok()?;
        let base = Uuid::new_v5(&Uuid::NAMESPACE_OID, line.as_bytes());
        let repeat = self.seen.entry(base).or_default();
        event.id = match *repeat {
            0 => base,
            n => Uuid::new_v5(&base, &n.to_be_bytes()),
        };
        *repeat += 1;
        event.make_safe();
        Some(event)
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
    settle_years(&mut events);
    events
}

// iso and rfc 5424 lines start with the year, after an optional <priority>
fn has_year(raw: &str) -> bool {
    let body = raw.strip_prefix('<').and_then(|r| r.split_once('>')).map_or(raw, |(_, r)| r);
    let body = body.strip_prefix("1 ").unwrap_or(body);
    body.starts_with(|c: char| c.is_ascii_digit())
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
// so every source is parsed on its own and duplicates are dropped here
pub fn merge(sources: Vec<Vec<TelemetryEvent>>) -> Vec<TelemetryEvent> {
    let mut seen = HashSet::new();
    let mut events: Vec<TelemetryEvent> =
        sources.into_iter().flatten().filter(|e| seen.insert(e.id)).collect();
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
    }

    #[test]
    fn a_line_in_two_files_counts_once() {
        let one = || parse_lines([LINE].into_iter(), "t");
        assert_eq!(merge(vec![one(), one()]).len(), 1);
    }
}
