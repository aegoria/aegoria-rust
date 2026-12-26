use tracing::{info, warn};

use crate::core::telemetry_event::{EventType, TelemetryEvent};
use crate::detect::finding::{Finding, carry_on};
use crate::detect::{self, incident, tools};

use super::{AnalysisResult, Analyzer};

pub struct BehaviorEngine;

// a real log of two weeks had fewer than a thousand. more than this means somebody is filling the
// log with made up names, and the report still has to stay small enough to be read and stored
const MAX_FINDINGS: usize = 2_000;

const LOGIN_ATTACKS: &[&str] = &["brute_force", "password_spraying", "slow_brute_force"];
const NETWORK: &[&str] = &["port_scan", "suspicious_port"];
// rules that tie several events together
const SEQUENCES: &[&str] = &[
    "login_after_brute_force",
    "escalation_after_suspicious_login",
    "escalation_by_targeted_account",
];

impl Analyzer for BehaviorEngine {
    fn analyze(&self, events: &[TelemetryEvent], before: Vec<Finding>) -> AnalysisResult {
        let mut findings = detect::detect(events);
        if !before.is_empty() {
            carry_on(&mut findings, before);
        }
        let findings_left_out = findings.len().saturating_sub(MAX_FINDINGS);
        if findings_left_out > 0 {
            warn!("too many findings, the {findings_left_out} least severe ones are left out");
            findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
            findings.truncate(MAX_FINDINGS);
            findings.sort_by_key(|f| f.first_seen);
        }
        let incidents = incident::group(&findings);
        info!(
            "analyzed {} events: {} findings, {} incidents",
            events.len(),
            findings.len(),
            incidents.len()
        );

        let of = |rules: &'static [&'static str]| {
            findings.iter().filter(move |f| rules.contains(&f.rule.as_str()))
        };
        let titles =
            |list: &mut dyn Iterator<Item = &Finding>| list.map(|f| f.title.clone()).collect();
        AnalysisResult {
            failed_logins: of(LOGIN_ATTACKS).count() as u32,
            privilege_escalations: events
                .iter()
                .filter(|e| e.event_type == EventType::PrivilegeEscalation)
                .count() as u32,
            suspicious_processes: tools::names(events),
            network_anomalies: titles(&mut of(NETWORK)),
            correlation_findings: titles(&mut of(SEQUENCES)),
            findings,
            findings_left_out,
            incidents,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_events_produce_empty_result() {
        let result = BehaviorEngine.analyze(&[], Vec::new());
        assert_eq!(result.failed_logins, 0);
        assert_eq!(result.privilege_escalations, 0);
        assert!(result.suspicious_processes.is_empty());
        assert!(result.findings.is_empty());
        assert!(result.incidents.is_empty());
    }
}
