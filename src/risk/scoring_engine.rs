use crate::analyzer::AnalysisResult;
use crate::core::risk_score::{RiskScore, score};

pub struct ScoringEngine;

impl ScoringEngine {
    pub fn score(&self, result: &AnalysisResult) -> RiskScore {
        RiskScore::from_score(score(result.findings.iter()))
    }
}
