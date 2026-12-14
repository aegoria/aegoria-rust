// connection rules, fed mostly by firewall log lines

use std::collections::{BTreeMap, BTreeSet};

use chrono::Duration;

use super::finding::{Finding, Rule, list, times, unique};
use crate::core::telemetry_event::{EventType, Outcome, Severity, TelemetryEvent};

const SCAN_PORTS: usize = 10;
const BACKDOOR_PORTS: &[u16] = &[1337, 4444, 5555, 6666, 31337];

const PORT_SCAN: Rule = Rule {
    name: "port_scan",
    severity: Severity::Medium,
    tactic: "reconnaissance",
    technique: "T1595",
    recommendation: "block the source address and check that only intended ports are reachable",
};
const BACKDOOR_PORT: Rule = Rule {
    name: "suspicious_port",
    severity: Severity::High,
    tactic: "command and control",
    technique: "T1571",
    recommendation: "find the process behind the connection: this port is a common default for remote shells",
};

pub fn detect(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let network: Vec<&TelemetryEvent> =
        events.iter().filter(|e| e.event_type == EventType::NetworkConnection).copied().collect();
    let mut findings = port_scans(&network);
    findings.extend(backdoor_ports(&network));
    findings
}

fn port_scans(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut by_source: BTreeMap<&str, Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events {
        if let (Some(ip), Some(_)) = (event.source_ip.as_deref(), event.network_port) {
            by_source.entry(ip).or_default().push(event);
        }
    }
    let mut findings = Vec::new();
    for (ip, probes) in by_source {
        for session in probes.chunk_by(|a, b| b.timestamp - a.timestamp <= Duration::minutes(5)) {
            let ports: BTreeSet<u16> = session.iter().filter_map(|e| e.network_port).collect();
            if ports.len() >= SCAN_PORTS {
                let hosts = unique(session.iter().map(|e| e.hostname.as_str()));
                findings.push(PORT_SCAN.finding(
                    &[ip],
                    format!("port scan from {ip}"),
                    format!("{} different ports probed on {}", ports.len(), list(&hosts)),
                    Some(ip),
                    session,
                ));
            }
        }
    }
    findings
}

// blocked packets to these ports are background noise on any public address, so only traffic that
// was let through counts
fn backdoor_ports(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut seen: BTreeMap<(&str, u16, &str), Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events.iter().filter(|e| e.outcome != Some(Outcome::Failure)) {
        if let Some(port) = event.network_port.filter(|p| BACKDOOR_PORTS.contains(p)) {
            let ip = event.source_ip.as_deref().unwrap_or("unknown");
            seen.entry((&event.hostname, port, ip)).or_default().push(event);
        }
    }
    seen.into_iter()
        .map(|((host, port, ip), evidence)| {
            let peer = unique(evidence.iter().filter_map(|e| e.destination_ip.as_deref()));
            BACKDOOR_PORT.finding(
                &[host, &port.to_string(), ip],
                format!("connection on port {port} at {host}"),
                format!("{ip} to {}:{port}, {}", list(&peer), times(evidence.len())),
                Some(ip),
                &evidence,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use crate::engine::parse_lines;

    fn rules(lines: &[String]) -> Vec<String> {
        let events = parse_lines(lines.iter().map(String::as_str), "t");
        super::detect(&events.iter().collect::<Vec<_>>()).into_iter().map(|f| f.rule).collect()
    }

    fn packet(second: u32, port: u16, action: &str) -> String {
        format!(
            "Mar 10 10:00:{second:02} gw kernel: [UFW {action}] IN=eth0 OUT= SRC=6.6.6.6 DST=10.0.0.5 PROTO=TCP SPT=4000 DPT={port}"
        )
    }

    #[test]
    fn finds_port_scans() {
        let scan: Vec<String> = (0..12).map(|i| packet(i, 20 + i as u16, "BLOCK")).collect();
        assert_eq!(rules(&scan), ["port_scan"]);
        // the same port over and over is a busy client, not a scan
        let busy: Vec<String> = (0..12).map(|i| packet(i, 443, "ALLOW")).collect();
        assert!(rules(&busy).is_empty());
    }

    #[test]
    fn only_allowed_traffic_to_shell_ports_matters() {
        assert_eq!(rules(&[packet(0, 4444, "ALLOW")]), ["suspicious_port"]);
        assert!(rules(&[packet(0, 4444, "BLOCK")]).is_empty());
    }
}
