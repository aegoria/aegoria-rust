// the sample logs, end to end: every planted attack is found and nothing else is

use std::path::Path;
use std::process::Command;
use std::time::Instant;

use aegoria_rust::collector::read_tail;
use aegoria_rust::core::risk_score::RiskLevel;
use aegoria_rust::core::telemetry_event::{Request, Severity, TelemetryEvent};
use aegoria_rust::engine;
use aegoria_rust::reports::report_builder::SecurityReport;
use aegoria_rust::threat_intel::intel_engine::IntelEngine;

fn report(folders: &[&str]) -> SecurityReport {
    let mut sources = Vec::new();
    for folder in folders {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata").join(folder);
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            let lines = read_tail(&path, 0).unwrap();
            sources.push((path, engine::parse_lines(lines.iter().map(String::as_str), "test")));
        }
    }
    engine::analyze(&mut engine::merge(sources, None), &IntelEngine::new(), Instant::now())
}

fn rules(report: &SecurityReport) -> Vec<&str> {
    let mut rules: Vec<&str> = report.findings.iter().map(|f| f.rule.as_str()).collect();
    rules.sort();
    rules
}

#[test]
fn linux_shows_a_full_takeover() {
    let report = report(&["linux"]);
    assert_eq!(
        rules(&report),
        [
            "account_enumeration",
            "escalation_after_suspicious_login",
            "login_after_brute_force",
            "offensive_tool",
            "offensive_tool",
            "password_spraying",
        ]
    );
    // the takeover, and a stranger at another address who tried some names and left
    assert_eq!(report.incidents.len(), 2);
    assert_eq!(report.incidents[1].source_ips, ["198.51.100.23"]);
    let incident = &report.incidents[0];
    assert_eq!(incident.severity, Severity::Critical);
    assert_eq!(incident.hosts, ["web-prod-01"]);
    assert!(incident.users.contains(&"backup".to_string()));
    assert_eq!(report.risk_level, RiskLevel::Critical);
}

#[test]
fn macos_shows_an_attack_without_a_login() {
    let report = report(&["macos"]);
    assert_eq!(report.incidents.len(), 1);
    assert!(rules(&report).contains(&"escalation_by_targeted_account"));
    // nobody got in through ssh here, so nothing may claim that
    assert!(!rules(&report).contains(&"login_after_brute_force"));
}

#[test]
fn windows_attacks_are_found() {
    let report = report(&["windows"]);
    for rule in ["brute_force", "admin_group_changed", "powershell_download", "offensive_tool"] {
        assert!(rules(&report).contains(&rule), "{rule}");
    }
}

#[test]
fn every_request_to_the_shop_is_read() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/web/access.log");
    let lines = read_tail(&path, 0).unwrap();
    let events = engine::parse_lines(lines.iter().map(String::as_str), "test");
    assert_eq!(events.len(), lines.len());
    let some = |wanted: fn(&TelemetryEvent, &Request) -> bool| {
        events.iter().any(|e| wanted(e, e.request.as_ref().unwrap()))
    };
    assert!(some(|e, _| e.source_ip.as_deref() == Some("2001:db8:4f2::1d")));
    assert!(
        some(|e, r| e.username.as_deref() == Some("maria") && r.path() == "/backoffice/orders")
    );
    assert!(some(|_, r| r.path() == "/caf\u{e9}-cups"));
    assert!(some(|_, r| r.agent.contains("\"Fold\"")));
    assert!(some(|_, r| r.target.starts_with("/download") && r.target.contains("../../")));
}

#[test]
fn what_an_intruder_does_on_a_web_server_is_seen() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/web/audit.log");
    let lines = read_tail(&path, 0).unwrap();
    let programs = lines.iter().filter(|line| line.contains(" type=EXECVE ")).count();
    let events = engine::parse_lines(lines.iter().map(String::as_str), "test");
    assert_eq!(events.len(), programs);
    // the file starts in the middle of the first event, so nobody knows who that was
    assert_eq!(events.iter().filter(|e| e.username.is_none()).count(), 1);
    assert!(events.iter().all(|e| e.hostname == "shop-01"));
}

#[test]
fn an_attack_on_the_shop_is_one_story() {
    let report = report(&["web"]);
    // the new account is in the log of auditd and in the journal, and refused attacks came from two strangers
    assert_eq!(
        rules(&report),
        [
            "account_created",
            "account_created",
            "credential_file_access",
            "forged_log_entry",
            "login_from_listed_address",
            "reverse_shell",
            "service_account_switch",
            "web_account_commands",
            "web_attack_refused",
            "web_attack_refused",
            "web_scan",
            "web_shell",
        ]
    );
    let [takeover, others] = report.incidents.as_slice() else { panic!("{:?}", report.incidents) };
    assert_eq!(takeover.title, "host takeover on shop-01 from 203.0.113.50");
    assert_eq!(takeover.finding_ids.len(), 11);
    assert!(others.background && others.source_ips == ["198.51.100.200"]);
    // auditd does not say who asked for the commands, the access log does
    let commands = report.findings.iter().find(|f| f.rule == "web_account_commands").unwrap();
    assert_eq!(commands.source_ip.as_deref(), Some("203.0.113.50"));
}

#[test]
fn the_journal_knows_who_wrote_an_entry() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/web/journal.json");
    let lines = read_tail(&path, 0).unwrap();
    let events = engine::parse_lines(lines.iter().map(String::as_str), "test");
    assert_eq!(events.len(), lines.len());
    let logins: Vec<_> = events
        .iter()
        .filter(|e| e.is_successful_login())
        .map(|e| (e.username.as_deref().unwrap(), e.source_ip.as_deref().unwrap()))
        .collect();
    // maria did not come a second time. that was the intruder's script
    assert_eq!(logins, [("maria", "10.8.0.20"), ("support", "203.0.113.50")]);
    let made_up: Vec<_> = events.iter().filter(|e| e.is_forged).collect();
    assert_eq!(made_up.len(), 1);
    assert_eq!(made_up[0].process_name.as_deref(), Some("php-fpm8.2"));
}

#[test]
fn the_readme_shows_what_the_demo_prints() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let readme = std::fs::read_to_string(root.join("README.md")).unwrap().replace("\r\n", "\n");
    let shown = readme.split("demo --summary\n").nth(1).unwrap().split("```").next().unwrap();
    let demo = Command::new(env!("CARGO_BIN_EXE_aegoria-rust"))
        .args(["demo", "--summary"])
        .current_dir(root)
        .output()
        .unwrap();
    let printed = String::from_utf8(demo.stdout).unwrap();
    assert!(printed.starts_with(shown), "it prints\n{printed}");
}

#[test]
fn platforms_are_separate_incidents() {
    let report = report(&["linux", "macos", "windows"]);
    assert!(report.incidents.len() >= 3);
    // worst first
    assert!(report.incidents.is_sorted_by(|a, b| a.score >= b.score));
}

#[test]
fn evidence_is_always_in_the_timeline() {
    let report = report(&["linux", "macos", "windows"]);
    let timeline: std::collections::HashSet<_> =
        report.attack_timeline.events.iter().map(|e| e.id).collect();
    for finding in &report.findings {
        assert!(!finding.event_ids.is_empty(), "{}", finding.title);
        assert!(finding.event_ids.iter().all(|id| timeline.contains(id)), "{}", finding.title);
        assert_ne!(finding.technique_name, "unknown technique", "{}", finding.technique);
    }
    assert!(report.attack_timeline.events.is_sorted_by_key(|e| e.timestamp));
}

#[test]
fn scanning_twice_gives_the_same_ids() {
    let (a, b) = (report(&["linux"]), report(&["linux"]));
    let ids = |r: &SecurityReport| r.incidents.iter().map(|i| i.id.clone()).collect::<Vec<_>>();
    assert_eq!(ids(&a), ids(&b));
    assert_eq!(a.attack_timeline.events[0].id, b.attack_timeline.events[0].id);
}

#[test]
fn reports_survive_a_json_round_trip() {
    let json = serde_json::to_string(&report(&["linux"])).unwrap();
    let back: SecurityReport = serde_json::from_str(&json).unwrap();
    assert_eq!(back.schema_version, 2);
    assert_eq!(back.incidents.len(), 2);
}

#[test]
fn a_quiet_system_is_low_risk() {
    let lines = [
        "Mar 10 10:00:00 host cron[1]: job completed",
        "Mar 10 10:00:01 host kernel: all good",
        "Mar 10 10:00:02 host sshd[4]: Accepted publickey for deploy from 10.0.0.4 port 4000 ssh2",
        "Mar 10 10:00:03 host sudo: deploy : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update",
    ];
    let mut events = engine::parse_lines(lines.into_iter(), "test");
    let report = engine::analyze(&mut events, &IntelEngine::new(), Instant::now());
    assert_eq!(report.risk_score, 0);
    assert!(report.recommendations[0].contains("no immediate action"));
}
