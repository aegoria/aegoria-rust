// turns events into findings (one suspicious behaviour with its evidence) and groups related
// findings into incidents (one story an analyst can act on)

pub mod auth;
pub mod command_line;
pub mod commands;
pub mod finding;
pub mod incident;
pub mod mitre;
pub mod network;
pub mod tools;
pub mod web;

use crate::core::telemetry_event::TelemetryEvent;
use finding::Finding;

// whether the program an event is about is enough for a finding
pub fn is_telling(event: &TelemetryEvent) -> bool {
    let alone = [event];
    !tools::detect(&alone).is_empty()
        || !commands::detect(&alone).is_empty()
        || web::is_telling(event)
}

// every rule sees the events in time order, so sequences can be trusted
pub fn detect(events: &[TelemetryEvent]) -> Vec<Finding> {
    let mut ordered: Vec<&TelemetryEvent> = events.iter().collect();
    ordered.sort_by_key(|e| e.timestamp);

    let mut findings = auth::detect(&ordered);
    findings.extend(tools::detect(&ordered));
    findings.extend(commands::detect(&ordered));
    findings.extend(network::detect(&ordered));
    findings.extend(web::detect(&ordered));
    findings.sort_by(|a, b| a.first_seen.cmp(&b.first_seen).then_with(|| a.id.cmp(&b.id)));
    findings
}
