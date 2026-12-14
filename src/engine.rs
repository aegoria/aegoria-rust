// the one path from log lines to a report, shared by the api, the command line and streaming

use std::collections::{HashMap, HashSet};
use std::time::Instant;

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
    lines.filter_map(|line| parser.parse(line)).collect()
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
    fn a_line_in_two_files_counts_once() {
        let one = || parse_lines([LINE].into_iter(), "t");
        assert_eq!(merge(vec![one(), one()]).len(), 1);
    }
}
