use crate::analyzer::AnalysisResult;
use crate::core::risk_score::{RiskScore, score};

pub struct ScoringEngine;

impl ScoringEngine {
    pub fn score(&self, result: &AnalysisResult) -> RiskScore {
        let background: std::collections::HashSet<&str> = result
            .incidents
            .iter()
            .filter(|i| i.background)
            .flat_map(|i| i.finding_ids.iter().map(String::as_str))
            .collect();
        let serious = score(result.findings.iter().filter(|f| !background.contains(f.id.as_str())));
        let noise = result.incidents.iter().filter(|i| i.background).map(|i| i.score).max();
        RiskScore::from_score(serious.max(noise.unwrap_or(0)))
    }
}
