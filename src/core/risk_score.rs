use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::core::telemetry_event::Severity;
use crate::detect::finding::Finding;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskScore {
    pub total_score: u32,
    pub level: RiskLevel,
}

impl RiskScore {
    pub fn from_score(total_score: u32) -> Self {
        let level = match total_score {
            0..=19 => RiskLevel::Low,
            20..=49 => RiskLevel::Medium,
            50..=79 => RiskLevel::High,
            _ => RiskLevel::Critical,
        };
        Self { total_score, level }
    }
}

fn weight(severity: Severity) -> f64 {
    match severity {
        Severity::Critical => 0.55,
        Severity::High => 0.30,
        Severity::Medium => 0.12,
        Severity::Low => 0.04,
        Severity::Info => 0.0,
    }
}

// each finding removes a share of the remaining distance to 100, so the score climbs quickly for a
// serious attack but only reaches the top with overwhelming evidence. every repeat of the same rule
// counts half as much as the one before: ten scanners are not ten times worse than one
pub fn score<'a>(findings: impl Iterator<Item = &'a Finding>) -> u32 {
    let mut sorted: Vec<&Finding> = findings.collect();
    sorted.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let mut repeats: HashMap<&str, i32> = HashMap::new();
    let mut safe = 1.0;
    for finding in sorted {
        let seen = repeats.entry(&finding.rule).or_default();
        safe *= 1.0 - weight(finding.severity) * 0.5_f64.powi(*seen);
        *seen += 1;
    }
    ((1.0 - safe) * 100.0).round() as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;

    fn finding(rule: &str, severity: Severity) -> Finding {
        Finding {
            subject: String::new(),
            id: String::new(),
            rule: rule.into(),
            title: String::new(),
            description: String::new(),
            severity,
            tactic: String::new(),
            technique: String::new(),
            technique_name: String::new(),
            hosts: vec![],
            users: vec![],
            source_ip: None,
            first_seen: Utc::now(),
            last_seen: Utc::now(),
            count: 1,
            event_ids: vec![],
            recommendation: String::new(),
        }
    }

    #[test]
    fn nothing_found_is_zero() {
        assert_eq!(score([].iter()), 0);
        assert_eq!(RiskScore::from_score(0).level, RiskLevel::Low);
    }

    #[test]
    fn severity_sets_the_level() {
        let level = |s| RiskScore::from_score(score([finding("a", s)].iter())).level;
        assert_eq!(level(Severity::Medium), RiskLevel::Low);
        assert_eq!(level(Severity::High), RiskLevel::Medium);
        assert_eq!(level(Severity::Critical), RiskLevel::High);
    }

    #[test]
    fn repeats_matter_less_than_variety() {
        let same: Vec<_> = (0..4).map(|_| finding("a", Severity::High)).collect();
        let varied: Vec<_> = ["a", "b", "c", "d"].map(|r| finding(r, Severity::High)).into();
        assert!(score(same.iter()) < score(varied.iter()));
        assert!(score(same.iter()) > score(same[..1].iter()));
    }

    #[test]
    fn never_exceeds_a_hundred() {
        let many: Vec<_> = (0..200).map(|i| finding(&i.to_string(), Severity::Critical)).collect();
        assert_eq!(score(many.iter()), 100);
    }
}
