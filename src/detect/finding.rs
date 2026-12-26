use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::mitre;
use crate::core::telemetry_event::{Severity, TelemetryEvent};

// enough to check a finding by hand without copying a whole attack into the report
const MAX_EVIDENCE: usize = 50;

// one suspicious behaviour, with what it is about and which events prove it
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    // derived from rule, subject and start time, so the same activity keeps its id across scans
    pub id: String,
    pub rule: String,
    pub title: String,
    pub description: String,
    pub severity: Severity,
    pub tactic: String,
    pub technique: String,
    pub technique_name: String,
    pub hosts: Vec<String>,
    pub users: Vec<String>,
    pub source_ip: Option<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    // how many log entries are behind this, repeats included
    pub count: u32,
    pub event_ids: Vec<Uuid>,
    pub recommendation: String,
}

// the fixed part of a rule
pub struct Rule {
    pub name: &'static str,
    pub severity: Severity,
    pub tactic: &'static str,
    pub technique: &'static str,
    pub recommendation: &'static str,
}

impl Rule {
    // key names the subject (an address, a host, an account). together with the parent technique and
    // the start time it makes the id, so nothing that can change as an attack grows may go in it.
    // panics on empty evidence, which would be a bug in the calling rule
    pub fn finding(
        &self,
        key: &[&str],
        title: String,
        description: String,
        source_ip: Option<&str>,
        evidence: &[&TelemetryEvent],
    ) -> Finding {
        let first = evidence.iter().map(|e| e.timestamp).min().expect("finding without evidence");
        let last = evidence.iter().map(|e| e.timestamp).max().unwrap_or(first);
        // t1110.001 and t1110.003 share a parent: guessing that turns into spraying stays one finding
        let family = self.technique.split('.').next().unwrap_or(self.technique);
        Finding {
            id: stable_id(&[self.tactic, family, &key.join("/"), &first.to_rfc3339()]),
            rule: self.name.into(),
            title,
            description,
            severity: self.severity,
            tactic: self.tactic.into(),
            technique: self.technique.into(),
            technique_name: mitre::technique_name(self.technique).into(),
            hosts: unique(evidence.iter().map(|e| e.hostname.as_str())),
            // whoever asks a website for something can write any name into the request
            users: unique(
                evidence
                    .iter()
                    .filter(|e| e.request.is_none())
                    .filter_map(|e| e.username.as_deref()),
            ),
            source_ip: source_ip.map(String::from),
            first_seen: first,
            last_seen: last,
            count: capped(evidence.iter().map(|e| e.repeat_count)),
            event_ids: evidence.iter().take(MAX_EVIDENCE).map(|e| e.id).collect(),
            recommendation: self.recommendation.into(),
        }
    }
}

pub fn stable_id(parts: &[&str]) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, parts.join("\u{1f}").as_bytes()).to_string()
}

// a sum that stops at what a signed 32 bit column can hold. a forged "message repeated 4000000000
// times" must not wrap it around to a harmless number
pub fn capped(counts: impl Iterator<Item = u32>) -> u32 {
    counts.map(u64::from).sum::<u64>().min(i32::MAX as u64) as u32
}

// "once", "4 times"
pub fn times(count: usize) -> String {
    if count == 1 { "once".into() } else { format!("{count} times") }
}

// sorted and deduplicated
pub fn unique<'a>(values: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut out: Vec<String> = values.filter(|v| !v.is_empty()).map(String::from).collect();
    out.sort();
    out.dedup();
    out
}

// "root, admin and 3 more"
pub fn list(values: &[String]) -> String {
    match values.len() {
        0 => "unknown".into(),
        1..=3 => values.join(", "),
        n => format!("{} and {} more", values[..3].join(", "), n - 3),
    }
}
