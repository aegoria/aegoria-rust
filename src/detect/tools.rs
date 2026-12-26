// known offensive tools, matched by name

use std::collections::BTreeMap;

use super::command_line::{file_name, steps};
use super::finding::{Finding, Rule, times};
use crate::core::log_source::LogSource;
use crate::core::telemetry_event::{EventType, Severity, TelemetryEvent};

const SCANNER: Rule = Rule {
    name: "offensive_tool",
    severity: Severity::High,
    tactic: "discovery",
    technique: "T1046",
    recommendation: "find out who started the tool and why, and isolate the host if nobody can say",
};
const CRACKER: Rule = Rule { tactic: "credential access", technique: "T1110.002", ..SCANNER };
const GUESSER: Rule = Rule { tactic: "credential access", technique: "T1110.001", ..SCANNER };
const EXPLOIT: Rule = Rule { tactic: "initial access", technique: "T1190", ..SCANNER };
const TUNNEL: Rule = Rule { tactic: "command and control", technique: "T1571", ..SCANNER };

// name, rule and what it is
type Tool = (&'static str, &'static Rule, &'static str);

const TOOLS: &[Tool] = &[
    ("nmap", &SCANNER, "network scanner"),
    ("masscan", &SCANNER, "network scanner"),
    ("rustscan", &SCANNER, "network scanner"),
    ("nikto", &SCANNER, "web scanner"),
    ("gobuster", &SCANNER, "web content scanner"),
    ("dirb", &SCANNER, "web content scanner"),
    ("ffuf", &SCANNER, "web content scanner"),
    ("wfuzz", &SCANNER, "web fuzzer"),
    ("hydra", &GUESSER, "online password guesser"),
    ("medusa", &GUESSER, "online password guesser"),
    ("john", &CRACKER, "password cracker"),
    ("hashcat", &CRACKER, "password cracker"),
    ("sqlmap", &EXPLOIT, "sql injection tool"),
    ("msfconsole", &EXPLOIT, "exploitation framework"),
    ("metasploit", &EXPLOIT, "exploitation framework"),
    ("nc", &TUNNEL, "raw network pipe"),
    ("ncat", &TUNNEL, "raw network pipe"),
    ("netcat", &TUNNEL, "raw network pipe"),
    ("socat", &TUNNEL, "raw network pipe"),
    ("chisel", &TUNNEL, "tunnelling tool"),
];

// "/usr/bin/nc" and "hashcat.exe" match, "launchd" does not match "nc"
fn lookup(program: &str) -> Option<&'static Tool> {
    let file = program.rsplit(['/', '\\']).next().unwrap_or(program).to_ascii_lowercase();
    let name = file.strip_suffix(".exe").unwrap_or(&file);
    TOOLS.iter().find(|(tool, _, _)| *tool == name)
}

// auditd has an event of its own for whatever a shell or sudo starts, the other logs only show the line
fn launched(event: &TelemetryEvent) -> Option<&'static Tool> {
    match event.source {
        LogSource::Audit => event.command.as_deref().map(file_name).and_then(lookup),
        _ => steps(event).iter().find_map(|step| lookup(step.program)),
    }
}

pub fn detect(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut seen: BTreeMap<(&str, &str), (&Rule, &str, Vec<&TelemetryEvent>)> = BTreeMap::new();
    for &event in events {
        // a process that logs under the tool's own name, or a tool started through sudo or cron
        let process = event
            .process_name
            .as_deref()
            .filter(|_| event.event_type == EventType::ProcessExecution)
            .and_then(lookup);
        if let Some((tool, rule, kind)) = process.or_else(|| launched(event)) {
            seen.entry((&event.hostname, tool))
                .or_insert_with(|| (rule, kind, Vec::new()))
                .2
                .push(event);
        }
    }
    seen.into_iter()
        .map(|((host, tool), (rule, kind, evidence))| {
            rule.finding(
                &[host, tool],
                format!("{tool} ran on {host}"),
                format!("{kind}, seen {}", times(evidence.len())),
                None,
                &evidence,
            )
        })
        .collect()
}

// distinct tool names, for the report's overview
pub fn names(events: &[TelemetryEvent]) -> Vec<String> {
    let ordered: Vec<&TelemetryEvent> = events.iter().collect();
    let mut names: Vec<String> = detect(&ordered)
        .iter()
        .filter_map(|f| f.title.split_whitespace().next().map(String::from))
        .collect();
    names.sort();
    names.dedup();
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_file_names_only() {
        for hit in ["nmap", "/usr/bin/nc", "hashcat.exe", "C:\\tools\\MASSCAN.EXE"] {
            assert!(lookup(hit).is_some(), "{hit}");
        }
        for miss in ["launchd", "com.apple.xpc.launchd", "ncdu", "johnson", ""] {
            assert!(lookup(miss).is_none(), "{miss}");
        }
    }
}
