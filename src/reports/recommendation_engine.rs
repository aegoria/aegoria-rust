use crate::analyzer::AnalysisResult;

const MAX_INCIDENTS: usize = 8;
const PER_INCIDENT: usize = 2;

pub struct RecommendationEngine;

impl RecommendationEngine {
    // the most urgent advice for the most serious incidents. each incident carries its full list
    pub fn generate(&self, result: &AnalysisResult) -> Vec<String> {
        let recs: Vec<String> = result
            .incidents
            .iter()
            .take(MAX_INCIDENTS)
            .flat_map(|incident| {
                incident
                    .recommendations
                    .iter()
                    .take(PER_INCIDENT)
                    .map(|advice| format!("{}: {advice}", incident.title))
            })
            .collect();
        if recs.is_empty() {
            return vec!["no immediate action required.".into()];
        }
        recs
    }
}
