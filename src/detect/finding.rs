use std::collections::{HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};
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
    // the same without the start time
    #[serde(skip)]
    pub subject: String,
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
        let subject = [self.tactic, family, &key.join("/")].join(SEPARATOR);
        Finding {
            id: stable_id(&[&subject, &first.to_rfc3339()]),
            subject,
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

const SEPARATOR: &str = "\u{1f}";

pub fn stable_id(parts: &[&str]) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, parts.join(SEPARATOR).as_bytes()).to_string()
}

// findings on one host further apart than this are treated as separate stories
pub fn max_gap() -> Duration {
    Duration::hours(2)
}

impl Finding {
    fn follows(&self, old: &Finding) -> bool {
        self.first_seen - old.last_seen <= max_gap() && self.last_seen >= old.first_seen
    }

    // the same activity, seen for longer. half of it can look more harmless than all of it did
    fn extended(self, rest: Finding) -> Finding {
        let is_told_better = rest.rule == self.rule || rest.severity > self.severity;
        let both =
            |old: &[String], new: &[String]| unique(old.iter().chain(new).map(String::as_str));
        Finding {
            hosts: both(&self.hosts, &rest.hosts),
            users: both(&self.users, &rest.users),
            first_seen: self.first_seen.min(rest.first_seen),
            last_seen: self.last_seen.max(rest.last_seen),
            count: self.count.max(rest.count),
            id: self.id.clone(),
            event_ids: self.event_ids.clone(),
            ..if is_told_better { rest } else { self }
        }
    }
}

// the oldest events of a log that is followed have to go at some point. what was found in them stays found, and
// an attack that goes on keeps its id and its beginning. otherwise every new line would make a new attack of it
pub fn carry_on(findings: &mut Vec<Finding>, before: Vec<Finding>) {
    let known: HashSet<String> = before.iter().map(|f| f.id.clone()).collect();
    // either really new, or what is left of something older
    let (mut settled, new): (Vec<Finding>, Vec<Finding>) =
        findings.drain(..).partition(|f| known.contains(&f.id));
    let mut by_subject: HashMap<String, Vec<Finding>> = HashMap::new();
    for finding in new {
        by_subject.entry(finding.subject.clone()).or_default().push(finding);
    }
    let found: HashSet<String> = settled.iter().map(|f| f.id.clone()).collect();
    for old in before.into_iter().filter(|old| !found.contains(&old.id)) {
        let new = by_subject.entry(old.subject.clone()).or_default();
        settled.push(match new.iter().position(|f| f.follows(&old)) {
            Some(at) => old.extended(new.remove(at)),
            None => old,
        });
    }
    settled.extend(by_subject.into_values().flatten());
    settled.sort_by(|a, b| a.first_seen.cmp(&b.first_seen).then_with(|| a.id.cmp(&b.id)));
    *findings = settled;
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
