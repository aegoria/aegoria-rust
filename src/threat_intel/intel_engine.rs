use std::path::Path;

use crate::core::telemetry_event::TelemetryEvent;

use super::ip_reputation::IpReputationDb;

// enriches events with threat intelligence
#[derive(Default)]
pub struct IntelEngine {
    ip_db: IpReputationDb,
}

impl IntelEngine {
    pub fn new() -> Self {
        Self::default()
    }

    // the built in list plus the file, when one is configured
    pub fn with_list(path: Option<&Path>) -> anyhow::Result<Self> {
        let mut engine = Self::new();
        if let Some(path) = path {
            let added = engine.ip_db.load(path)?;
            tracing::info!("loaded {added} reputation entries from {}", path.display());
        }
        Ok(engine)
    }

    // safe to call again on events that were already enriched
    pub fn enrich(&self, event: &mut TelemetryEvent) {
        let source = event.source_ip.as_deref().and_then(|ip| self.ip_db.lookup(ip));
        let destination = event
            .destination_ip
            .as_deref()
            .and_then(|ip| self.ip_db.lookup(ip))
            .map(|tag| format!("{tag} (destination)"));
        for tag in source.into_iter().chain(destination) {
            if !event.threat_tags.contains(&tag) {
                event.threat_tags.push(tag);
            }
        }
    }

    pub fn enrich_batch(&self, events: &mut [TelemetryEvent]) {
        for event in events.iter_mut() {
            self.enrich(event);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_lines;

    #[test]
    fn tags_listed_sources_once() {
        let lines = [
            "Mar 10 10:00:00 web sshd[5]: Failed password for root from 203.0.113.9 port 22 ssh2",
            "Mar 10 10:00:00 web sshd[5]: Failed password for root from 10.0.0.1 port 22 ssh2",
        ];
        let mut events = parse_lines(lines.into_iter(), "t");
        let engine = IntelEngine::new();
        engine.enrich_batch(&mut events);
        engine.enrich_batch(&mut events);
        assert_eq!(events[0].threat_tags, ["listed address: demo range"]);
        assert!(events[1].threat_tags.is_empty());
    }
}
