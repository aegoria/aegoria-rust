use std::cmp::Reverse;
use std::collections::HashSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::core::telemetry_event::{EventType, Outcome, Severity, TelemetryEvent};
use crate::utils::text::cut;

// the ai service and the dashboard accept at most this many
pub const MAX_EVENTS: usize = 20_000;
// the dashboard refuses reports over 32 mb. twenty thousand ordinary events take about 14, but
// somebody filling the log with long lines must not keep the rest from arriving
const MAX_JSON: usize = 16 * 1024 * 1024;
const MAX_COMMAND: usize = 1_000;

// everything downstream services need, so they never have to guess from the description
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TimelineEvent {
    #[serde(default)]
    pub id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub event_type: String,
    pub description: String,
    pub severity: Severity,
    pub source_ip: Option<String>,
    pub username: Option<String>,
    #[serde(default)]
    pub hostname: Option<String>,
    #[serde(default)]
    pub destination_ip: Option<String>,
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default)]
    pub process_name: Option<String>,
    #[serde(default)]
    pub process_id: Option<u32>,
    #[serde(default)]
    pub command: Option<String>,
    #[serde(default)]
    pub outcome: Option<Outcome>,
    #[serde(default)]
    pub mitre_technique: Option<String>,
    #[serde(default)]
    pub threat_tags: Vec<String>,
    #[serde(default)]
    pub repeat_count: u32,
    #[serde(default)]
    pub raw_log: String,
}

impl TimelineEvent {
    fn new(e: &TelemetryEvent) -> Self {
        Self {
            id: e.id,
            timestamp: e.timestamp,
            event_type: e.event_type.label().into(),
            description: describe_event(e),
            severity: e.severity,
            source_ip: e.source_ip.clone(),
            username: e.username.clone(),
            hostname: Some(e.hostname.clone()),
            destination_ip: e.destination_ip.clone(),
            port: e.network_port,
            process_name: e.process_name.clone(),
            process_id: e.process_id,
            command: e.command.as_deref().map(|c| cut(c, MAX_COMMAND).to_string()),
            outcome: e.outcome,
            mitre_technique: e.mitre_technique.clone(),
            threat_tags: e.threat_tags.clone(),
            repeat_count: e.repeat_count,
            raw_log: e.raw_log.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackTimeline {
    pub events: Vec<TimelineEvent>,
}

impl AttackTimeline {
    pub fn build(events: &[TelemetryEvent]) -> Self {
        Self::with_evidence(events, &HashSet::new())
    }

    // chronological. routine info events are left out unless a finding points at them. logins that
    // worked always stay: an investigation needs them to tell an account's owner from a stranger
    pub fn with_evidence(events: &[TelemetryEvent], evidence: &HashSet<Uuid>) -> Self {
        let mut kept: Vec<&TelemetryEvent> = events
            .iter()
            .filter(|e| {
                e.severity != Severity::Info || evidence.contains(&e.id) || e.is_successful_login()
            })
            .collect();
        // logins that worked first (they are few, and a crowd of failed ones would push them out),
        // then evidence, then the loudest, then the newest
        let rank = |e: &&TelemetryEvent| {
            Reverse((e.is_successful_login(), evidence.contains(&e.id), e.severity, e.timestamp))
        };
        if kept.len() > MAX_EVENTS {
            kept.sort_by_key(rank);
            kept.truncate(MAX_EVENTS);
        }
        let size =
            |e: &&TelemetryEvent| serde_json::to_vec(&TimelineEvent::new(e)).map_or(0, |j| j.len());
        if kept.iter().map(size).sum::<usize>() > MAX_JSON {
            kept.sort_by_key(rank);
            let mut total = 0;
            let fits = kept.iter().take_while(|e| {
                total += size(e);
                total <= MAX_JSON
            });
            kept.truncate(fits.count());
        }
        kept.sort_by_key(|e| e.timestamp);
        Self { events: kept.into_iter().map(TimelineEvent::new).collect() }
    }
}

fn describe_event(event: &TelemetryEvent) -> String {
    let user = event.username.as_deref().unwrap_or("unknown");
    let process = event.process_name.as_deref().unwrap_or("unknown");
    let text = match event.event_type {
        EventType::Authentication => {
            let from = event.source_ip.as_deref().unwrap_or("local");
            if event.is_failed_login() {
                format!("failed login attempt by {user} from {from}")
            } else if event.is_successful_login() {
                format!("successful login by {user} from {from}")
            } else {
                format!("{process}: {}", event.message)
            }
        }
        EventType::PrivilegeEscalation => {
            let target = event.privilege_level.as_deref().unwrap_or("root");
            let verb =
                if event.outcome == Some(Outcome::Failure) { "was refused" } else { "ran as" };
            match &event.command {
                Some(command) => format!("{user} {verb} {target}: {command}"),
                None => format!("privilege escalation by {user} to {target}"),
            }
        }
        EventType::NetworkConnection if event.source_ip.is_some() => {
            let from = event.source_ip.as_deref().unwrap_or("unknown");
            let to = event.destination_ip.as_deref().unwrap_or(&event.hostname);
            let port = event.network_port.map(|p| format!(":{p}")).unwrap_or_default();
            let blocked = if event.outcome == Some(Outcome::Failure) { "blocked " } else { "" };
            format!("{blocked}connection from {from} to {to}{port}")
        }
        EventType::WebRequest => {
            format!("{} from {}", event.message, event.source_ip.as_deref().unwrap_or("unknown"))
        }
        _ => match (&event.command, event.privilege_level.as_deref()) {
            (Some(command), Some(runs_as)) if runs_as == user => format!("{user} ran {command}"),
            (Some(command), Some(runs_as)) => format!("{user} ran as {runs_as}: {command}"),
            (Some(command), None) => format!("{process}: {command}"),
            (None, _) => format!("{process}: {}", event.message),
        },
    };
    let text = cut(&text, 300);
    if event.repeat_count > 1 { format!("{text} (x{})", event.repeat_count) } else { text.into() }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_lines;

    #[test]
    fn sorted_described_and_without_noise() {
        let events = parse_lines(
            [
                "Mar 10 10:05:00 web sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/ls /root",
                "Mar 10 10:00:00 web sshd[5]: Failed password for root from 9.9.9.9 port 22 ssh2",
                "Mar 10 10:01:00 web cron[7]: job completed",
            ]
            .into_iter(),
            "t",
        );
        let timeline = AttackTimeline::build(&events);
        let text: Vec<&str> = timeline.events.iter().map(|e| e.description.as_str()).collect();
        assert_eq!(
            text,
            ["failed login attempt by root from 9.9.9.9", "alice ran as root: /bin/ls /root"]
        );
        assert_eq!(timeline.events[0].port, Some(22));

        // the quiet event comes back when a finding needs it as evidence
        let evidence = HashSet::from([events[2].id]);
        assert_eq!(AttackTimeline::with_evidence(&events, &evidence).events.len(), 3);
    }

    #[test]
    fn a_program_is_described_with_who_started_it() {
        let started = |who: &str| {
            let stamp = "msg=audit(1773136800.123:9):";
            let lines = [
                format!("type=SYSCALL {stamp} comm=\"id\" {who}"),
                format!("type=EXECVE {stamp} argc=2 a0=\"id\" a1=\"-u\""),
            ];
            describe_event(&parse_lines(lines.iter().map(String::as_str), "t")[0])
        };
        assert_eq!(started("auid=4294967295 uid=33"), "www-data ran id -u");
        assert_eq!(started("AUID=\"alice\" UID=\"root\""), "alice ran as root: id -u");
    }

    #[test]
    fn logins_that_worked_are_always_kept() {
        let events = parse_lines(
            ["Mar 10 10:00:00 web sshd[5]: Accepted publickey for alice from 10.0.0.8 port 50000 ssh2"]
                .into_iter(),
            "t",
        );
        let timeline = AttackTimeline::build(&events);
        assert_eq!(timeline.events.len(), 1, "{:?}", events[0].severity);
    }
}
