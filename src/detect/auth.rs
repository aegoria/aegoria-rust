// login and privilege rules. the order of events matters in all of them

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use chrono::{DateTime, Duration, Utc};

use super::command_line::{SHELLS, file_name};
use super::finding::{Finding, Rule, capped, list, unique};
use crate::core::telemetry_event::{EventType, Outcome, Severity, TelemetryEvent};
use crate::engine::FORGED;
use crate::threat_intel::ip_reputation::LISTED_TAG;
use crate::utils::text::cut;

const BURST_ATTEMPTS: u64 = 5;
const SLOW_ATTEMPTS: u32 = 15;
const SPRAY_USERS: usize = 4;
const UNKNOWN_USERS: usize = 3;

fn burst_window() -> Duration {
    Duration::minutes(10)
}
// how long after an attack a login or sudo still counts as part of it
fn follow_up_window() -> Duration {
    Duration::hours(2)
}

const BRUTE_FORCE: Rule = Rule {
    name: "brute_force",
    severity: Severity::High,
    tactic: "credential access",
    technique: "T1110.001",
    recommendation: "block the source address and require keys or mfa for remote logins",
};
const SPRAYING: Rule = Rule { name: "password_spraying", technique: "T1110.003", ..BRUTE_FORCE };
const SLOW_BRUTE_FORCE: Rule =
    Rule { name: "slow_brute_force", severity: Severity::Medium, ..BRUTE_FORCE };
const ENUMERATION: Rule = Rule {
    name: "account_enumeration",
    severity: Severity::Medium,
    tactic: "reconnaissance",
    technique: "T1589",
    recommendation: "rate limit the source address and check that login errors do not reveal valid names",
};
const COMPROMISE: Rule = Rule {
    name: "login_after_brute_force",
    severity: Severity::Critical,
    tactic: "initial access",
    technique: "T1078",
    recommendation: "treat the account as compromised: end its sessions, reset its credentials, review what it did",
};
const LISTED_LOGIN: Rule = Rule {
    name: "login_from_listed_address",
    severity: Severity::High,
    tactic: "initial access",
    technique: "T1078",
    recommendation: "confirm with the account owner that this login was theirs, reset the account if not",
};
const ESCALATION: Rule = Rule {
    name: "escalation_after_suspicious_login",
    severity: Severity::Critical,
    tactic: "privilege escalation",
    technique: "T1548.003",
    recommendation: "isolate the host: an untrusted session reached elevated privileges",
};
const TARGETED_ESCALATION: Rule = Rule {
    name: "escalation_by_targeted_account",
    severity: Severity::High,
    tactic: "privilege escalation",
    technique: "T1548.003",
    recommendation: "check that the account owner ran this command: the account was under attack shortly before",
};
const SUDO_DENIED: Rule = Rule {
    name: "sudo_denied",
    severity: Severity::Medium,
    tactic: "privilege escalation",
    technique: "T1548.003",
    recommendation: "ask the user what they were trying to do, and review the sudo policy for the host",
};

const SERVICE_SWITCH: Rule = Rule {
    name: "service_account_switch",
    severity: Severity::High,
    tactic: "privilege escalation",
    technique: "T1078.003",
    recommendation: "look for a web shell: a web server has no reason to become another user",
};
const FORGED_ENTRY: Rule = Rule {
    name: "forged_log_entry",
    severity: Severity::High,
    tactic: "stealth",
    technique: "T1036",
    recommendation: "somebody on this machine makes up log entries: trust only the journal, and find out which account it was",
};
// accounts web servers run as. nobody logs in with them
pub(super) const WEB_ACCOUNTS: &[&str] = &[
    "www-data", "apache", "nginx", "httpd", "http", "www", "wwwrun", "caddy", "lighttpd", "tomcat",
    "nobody",
];

pub fn detect(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let attacks = find_attacks(events);
    let mut findings: Vec<Finding> = attacks.iter().map(|a| a.finding.clone()).collect();
    findings.extend(enumeration(events));

    let (logins, suspicious) = suspicious_logins(events, &attacks);
    findings.extend(logins);
    findings.extend(escalations(events, &attacks, &suspicious));
    findings.extend(denied_sudo(events));
    findings.extend(service_switches(events));
    findings.extend(forged_entries(events));
    findings
}

struct Attack<'a> {
    ip: &'a str,
    hosts: BTreeSet<&'a str>,
    users: BTreeSet<&'a str>,
    // when enough attempts had piled up to call it an attack
    established: DateTime<Utc>,
    end: DateTime<Utc>,
    finding: Finding,
}

// sshd logs "invalid user x" and then "failed password for invalid user x" for one attempt, under
// one pid. only the second is counted, otherwise three typos would look like six attempts
fn countable_failures<'a>(events: &[&'a TelemetryEvent]) -> Vec<&'a TelemetryEvent> {
    let key = |e: &TelemetryEvent| (e.hostname.clone(), e.process_id, e.username.clone());
    let is_notice = |e: &TelemetryEvent| e.message.starts_with("Invalid user ");
    let answered: HashSet<_> = events
        .iter()
        .filter(|e| e.is_failed_login() && e.process_id.is_some() && !is_notice(e))
        .map(|e| key(e))
        .collect();
    events
        .iter()
        .filter(|e| e.is_failed_login() && !(is_notice(e) && answered.contains(&key(e))))
        .copied()
        .collect()
}

fn find_attacks<'a>(events: &[&'a TelemetryEvent]) -> Vec<Attack<'a>> {
    let mut by_ip: BTreeMap<&str, Vec<&TelemetryEvent>> = BTreeMap::new();
    for event in countable_failures(events) {
        if let Some(ip) = event.source_ip.as_deref() {
            by_ip.entry(ip).or_default().push(event);
        }
    }

    let mut attacks = Vec::new();
    for (ip, failures) in by_ip {
        let mut quiet: Vec<&TelemetryEvent> = Vec::new();
        for session in sessions(&failures) {
            match burst_start(session) {
                Some(at) => attacks.push(attack(ip, session, at, false)),
                None => quiet.extend(session),
            }
        }
        // spaced out to stay under the burst threshold, but still adding up
        if capped(quiet.iter().map(|e| e.repeat_count)) >= SLOW_ATTEMPTS {
            let end = quiet[quiet.len() - 1].timestamp;
            attacks.push(attack(ip, &quiet, end, true));
        }
    }
    attacks
}

// split on silences longer than the burst window
fn sessions<'a, 'b>(
    failures: &'b [&'a TelemetryEvent],
) -> impl Iterator<Item = &'b [&'a TelemetryEvent]> {
    failures.chunk_by(|a, b| b.timestamp - a.timestamp <= burst_window())
}

// the moment any ten minute stretch first reached the threshold
fn burst_start(session: &[&TelemetryEvent]) -> Option<DateTime<Utc>> {
    let mut start = 0;
    let mut attempts = 0;
    for event in session {
        attempts += u64::from(event.repeat_count);
        while event.timestamp - session[start].timestamp > burst_window() {
            attempts -= u64::from(session[start].repeat_count);
            start += 1;
        }
        if attempts >= BURST_ATTEMPTS {
            return Some(event.timestamp);
        }
    }
    None
}

fn attack<'a>(
    ip: &'a str,
    failures: &[&'a TelemetryEvent],
    established: DateTime<Utc>,
    slow: bool,
) -> Attack<'a> {
    let users: BTreeSet<&str> = failures.iter().filter_map(|e| e.username.as_deref()).collect();
    let hosts: BTreeSet<&str> = failures.iter().map(|e| e.hostname.as_str()).collect();
    let attempts = capped(failures.iter().map(|e| e.repeat_count));
    let (rule, verb) = match (slow, users.len() >= SPRAY_USERS) {
        (true, _) => (&SLOW_BRUTE_FORCE, "slow brute force"),
        (false, true) => (&SPRAYING, "password spraying"),
        (false, false) => (&BRUTE_FORCE, "brute force"),
    };
    let names = unique(users.iter().copied());
    let host_names = unique(hosts.iter().copied());
    let finding = rule.finding(
        &[ip, if slow { "slow" } else { "" }],
        format!("{verb} from {ip}"),
        format!("{attempts} failed logins against {} on {}", list(&names), list(&host_names)),
        Some(ip),
        failures,
    );
    Attack { ip, hosts, users, established, end: failures[failures.len() - 1].timestamp, finding }
}

fn enumeration(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut by_ip: BTreeMap<&str, Vec<&TelemetryEvent>> = BTreeMap::new();
    for event in events.iter().filter(|e| {
        e.is_failed_login()
            && (e.message.starts_with("Invalid user ") || e.message.contains(" for invalid user "))
    }) {
        if let Some(ip) = event.source_ip.as_deref() {
            by_ip.entry(ip).or_default().push(event);
        }
    }
    let mut findings = Vec::new();
    for (ip, attempts) in by_ip {
        for session in sessions(&attempts) {
            let names = unique(session.iter().filter_map(|e| e.username.as_deref()));
            if names.len() >= UNKNOWN_USERS {
                findings.push(ENUMERATION.finding(
                    &[ip],
                    format!("account names probed from {ip}"),
                    format!("{} names that do not exist were tried: {}", names.len(), list(&names)),
                    Some(ip),
                    session,
                ));
            }
        }
    }
    findings
}

// sessions that should not be trusted: host and account, then when and from where, in time order
type Sessions<'a> = HashMap<(&'a str, &'a str), Vec<(DateTime<Utc>, &'a str)>>;

fn suspicious_logins<'a>(
    events: &[&'a TelemetryEvent],
    attacks: &[Attack<'a>],
) -> (Vec<Finding>, Sessions<'a>) {
    let mut by_ip: HashMap<&str, Vec<&Attack>> = HashMap::new();
    for attack in attacks {
        by_ip.entry(attack.ip).or_default().push(attack);
    }
    let mut findings = Vec::new();
    let mut sessions = Sessions::new();
    let mut known = HashSet::new();

    for &event in events.iter().filter(|e| e.is_successful_login()) {
        let (Some(ip), Some(user)) = (event.source_ip.as_deref(), event.username.as_deref()) else {
            continue;
        };
        // the attack has to come first. a user who mistypes a password later is not an intruder
        let attack = by_ip.get(ip).into_iter().flatten().find(|a| {
            event.timestamp >= a.established && event.timestamp - a.end <= follow_up_window()
        });
        let listed = event.threat_tags.iter().any(|t| t.starts_with(LISTED_TAG));
        if attack.is_none() && !listed {
            continue;
        }
        let account = (event.hostname.as_str(), user);
        sessions.entry(account).or_default().push((event.timestamp, ip));
        if !known.insert((account, ip)) {
            continue;
        }
        findings.push(match attack {
            Some(a) => COMPROMISE.finding(
                &[&event.hostname, user, ip],
                format!("{user} logged in on {} after a brute force", event.hostname),
                format!("{ip} got in as {user} after {} failed logins", a.finding.count),
                Some(ip),
                &[event],
            ),
            None => LISTED_LOGIN.finding(
                &[&event.hostname, user, ip],
                format!("{user} logged in on {} from a listed address", event.hostname),
                format!("{ip} is on the reputation list: {}", event.threat_tags.join(", ")),
                Some(ip),
                &[event],
            ),
        });
    }
    (findings, sessions)
}

fn escalations(
    events: &[&TelemetryEvent],
    attacks: &[Attack],
    sessions: &Sessions,
) -> Vec<Finding> {
    let mut by_user: HashMap<&str, Vec<&Attack>> = HashMap::new();
    for attack in attacks {
        for user in &attack.users {
            by_user.entry(user).or_default().push(attack);
        }
    }
    // one finding per account and cause, with every command as evidence
    let mut grouped: BTreeMap<(bool, &str, &str, &str), Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events.iter().filter(|e| {
        e.event_type == EventType::PrivilegeEscalation && e.outcome != Some(Outcome::Failure)
    }) {
        let (Some(user), host) = (event.username.as_deref(), event.hostname.as_str()) else {
            continue;
        };
        let earliest = event.timestamp - follow_up_window();
        let session = sessions.get(&(host, user)).and_then(|opened| {
            let recent = opened.partition_point(|(at, _)| *at < earliest);
            opened.get(recent).filter(|(at, _)| *at <= event.timestamp)
        });
        if let Some((_, ip)) = session {
            grouped.entry((true, host, user, ip)).or_default().push(event);
        } else if let Some(a) = by_user.get(user).into_iter().flatten().find(|a| {
            event.timestamp >= a.established
                && event.timestamp - a.end <= follow_up_window()
                && a.hosts.contains(host)
        }) {
            grouped.entry((false, host, user, a.ip)).or_default().push(event);
        }
    }

    grouped
        .into_iter()
        .map(|((confirmed, host, user, ip), evidence)| {
            let commands = unique(evidence.iter().filter_map(|e| e.command.as_deref()));
            let ran = if commands.is_empty() {
                String::new()
            } else {
                format!(", running {}", list(&commands))
            };
            if confirmed {
                ESCALATION.finding(
                    &[host, user, ip],
                    format!("{user} gained elevated privileges on {host}"),
                    format!("the session opened from {ip} used sudo{ran}"),
                    Some(ip),
                    &evidence,
                )
            } else {
                TARGETED_ESCALATION.finding(
                    &[host, user, ip],
                    format!("{user} used sudo on {host} while under attack"),
                    format!("{ip} was guessing this account's password shortly before{ran}"),
                    Some(ip),
                    &evidence,
                )
            }
        })
        .collect()
}

// "su - root", "bash -p", or a program that is told to start a shell, such as "tar --x=exec=/bin/sh".
// a shell with a script is something the site was set up to do
fn opens_a_shell(command: &str) -> bool {
    let words: Vec<&str> = command.split([' ', '=']).map(file_name).collect();
    words.iter().enumerate().any(|(at, word)| {
        let is_bare = words[at + 1..].iter().all(|word| word.starts_with('-'));
        *word == "su" || SHELLS.contains(word) && is_bare
    })
}

fn service_switches(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut by_account: BTreeMap<(&str, &str, &str), Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events.iter().filter(|e| {
        e.event_type == EventType::PrivilegeEscalation
            && e.outcome == Some(Outcome::Success)
            && (e.process_name.as_deref() == Some("su")
                || e.command.as_deref().is_some_and(opens_a_shell))
    }) {
        let (Some(user), Some(target)) =
            (event.username.as_deref(), event.privilege_level.as_deref())
        else {
            continue;
        };
        if WEB_ACCOUNTS.contains(&user) {
            by_account.entry((&event.hostname, user, target)).or_default().push(event);
        }
    }
    by_account
        .into_iter()
        .map(|((host, user, target), evidence)| {
            let how = evidence[0].process_name.as_deref().unwrap_or("su");
            SERVICE_SWITCH.finding(
                &[host, user, target],
                format!("{user} became {target} on {host}"),
                format!("the web server account {user} switched to {target} with {how}"),
                None,
                &evidence,
            )
        })
        .collect()
}

// only journald can tell
fn forged_entries(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut by_name: BTreeMap<(&str, &str), Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events.iter().filter(|e| e.is_forged) {
        let claim = event.message.strip_prefix(FORGED).unwrap_or(&event.message);
        let name = claim.split(": ").next().unwrap_or_default();
        by_name.entry((&event.hostname, name)).or_default().push(event);
    }
    by_name
        .into_iter()
        .map(|((host, name), evidence)| {
            let program = evidence[0].process_name.as_deref().unwrap_or("another program");
            FORGED_ENTRY.finding(
                &[host, name],
                format!("log entries in the name of {name} on {host}"),
                format!(
                    "{program} wrote them, not {name}. the first {}",
                    cut(&evidence[0].message, 200)
                ),
                None,
                &evidence,
            )
        })
        .collect()
}

fn denied_sudo(events: &[&TelemetryEvent]) -> Vec<Finding> {
    let mut by_account: BTreeMap<(&str, &str), Vec<&TelemetryEvent>> = BTreeMap::new();
    for &event in events.iter().filter(|e| {
        e.event_type == EventType::PrivilegeEscalation && e.outcome == Some(Outcome::Failure)
    }) {
        let user = event.username.as_deref().unwrap_or("unknown");
        by_account.entry((&event.hostname, user)).or_default().push(event);
    }
    by_account
        .into_iter()
        .map(|((host, user), evidence)| {
            SUDO_DENIED.finding(
                &[host, user, "denied"],
                format!("{user} was refused sudo on {host}"),
                format!("{} refused attempt(s) to run commands as another user", evidence.len()),
                None,
                &evidence,
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::super::detect as detect_all;
    use crate::engine::parse_lines;
    use crate::threat_intel::intel_engine::IntelEngine;

    fn rules(lines: &[String]) -> Vec<String> {
        let mut events = parse_lines(lines.iter().map(String::as_str), "t");
        IntelEngine::default().enrich_batch(&mut events);
        detect_all(&events).into_iter().map(|f| f.rule).collect()
    }

    fn fail(minute: u32, second: u32, user: &str, ip: &str) -> String {
        format!(
            "Mar 10 10:{minute:02}:{second:02} web sshd[{minute}{second}]: Failed password for {user} from {ip} port 4000 ssh2"
        )
    }

    fn burst(ip: &str) -> Vec<String> {
        (0..6).map(|s| fail(0, s, "backup", ip)).collect()
    }

    #[test]
    fn finds_a_burst_followed_by_one_late_failure() {
        // regression: the old detector only looked at the last window, so this attack was invisible
        let mut lines = burst("9.9.9.9");
        lines.push(
            "Mar 10 17:00:00 web sshd[1]: Failed password for backup from 9.9.9.9 port 1 ssh2"
                .into(),
        );
        assert_eq!(rules(&lines), ["brute_force"]);
    }

    #[test]
    fn a_few_typos_are_not_an_attack() {
        assert!(rules(&burst("9.9.9.9")[..4]).is_empty());
        // three attempts on an unknown name log six lines, but are still three attempts
        let lines: Vec<String> = (0..3)
            .flat_map(|s| {
                [
                    format!("Mar 10 10:00:0{s} web sshd[7{s}]: Invalid user alcie from 9.9.9.9 port 1"),
                    format!("Mar 10 10:00:0{s} web sshd[7{s}]: Failed password for invalid user alcie from 9.9.9.9 port 1 ssh2"),
                ]
            })
            .collect();
        assert!(rules(&lines).is_empty());
    }

    #[test]
    fn folded_repeats_are_counted() {
        let line = "Mar 10 10:00:00 web sshd[5]: message repeated 5 times: [ Failed password for root from 9.9.9.9 port 22 ssh2]";
        assert_eq!(rules(&[line.into()]), ["brute_force"]);
    }

    #[test]
    fn many_users_is_spraying() {
        let lines: Vec<String> = ["a", "b", "c", "d", "e"]
            .iter()
            .enumerate()
            .map(|(i, u)| fail(0, i as u32, u, "9.9.9.9"))
            .collect();
        assert_eq!(rules(&lines), ["password_spraying"]);
    }

    #[test]
    fn patient_attackers_are_still_found() {
        // one attempt every 15 minutes never forms a burst
        let lines: Vec<String> = (0..20)
            .map(|i| format!("Mar 10 {:02}:{:02}:00 web sshd[{i}]: Failed password for root from 9.9.9.9 port 1 ssh2", i / 4, (i % 4) * 15))
            .collect();
        assert_eq!(rules(&lines), ["slow_brute_force"]);
    }

    #[test]
    fn success_then_sudo_after_an_attack_is_critical() {
        let mut lines = burst("9.9.9.9");
        lines.push(
            "Mar 10 10:05:00 web sshd[8]: Accepted password for backup from 9.9.9.9 port 1 ssh2"
                .into(),
        );
        lines.push(
            "Mar 10 10:06:00 web sudo: backup : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/bash"
                .into(),
        );
        assert_eq!(
            rules(&lines),
            ["brute_force", "login_after_brute_force", "escalation_after_suspicious_login"]
        );
    }

    #[test]
    fn order_matters() {
        // the sudo and the login happened before the attack, so they are not part of it
        let mut lines = vec![
            "Mar 10 09:00:00 web sshd[8]: Accepted password for backup from 9.9.9.9 port 1 ssh2".to_string(),
            "Mar 10 09:01:00 web sudo: backup : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update".into(),
        ];
        lines.extend(burst("9.9.9.9"));
        assert_eq!(rules(&lines), ["brute_force"]);
    }

    #[test]
    fn a_web_server_becoming_a_user_is_suspicious() {
        for line in [
            "Mar 10 10:00:00 web su[7]: Successful su for alice by www-data",
            "Mar 10 10:00:00 web su[7]: (to alice) www-data on pts/1",
        ] {
            assert_eq!(rules(&[line.into()]), ["service_account_switch"], "{line}");
        }
        assert!(
            rules(&["Mar 10 10:00:00 web su[7]: Successful su for root by alice".into()])
                .is_empty()
        );
    }

    #[test]
    fn a_web_server_that_gets_a_shell_through_sudo_is_suspicious() {
        let sudo = |user: &str, command: &str| {
            rules(&[format!(
                "Mar 10 10:00:00 web sudo: {user} : PWD=/ ; USER=root ; COMMAND={command}"
            )])
        };
        for command in [
            "/bin/bash",
            "/usr/bin/bash -p",
            "/usr/bin/su -",
            "/bin/sh -c /bin/sh",
            "/usr/bin/tar -cf /dev/null x --checkpoint=1 --checkpoint-action=exec=/bin/sh",
        ] {
            assert_eq!(sudo("www-data", command), ["service_account_switch"], "{command}");
            assert!(sudo("alice", command).is_empty(), "{command}");
        }
        // what a site may have been set up to do
        for command in [
            "/usr/bin/systemctl reload php8.2-fpm",
            "/bin/bash /srv/deploy.sh",
            "/bin/sh -c /srv/deploy.sh",
            "/usr/bin/tar -czf /srv/backup.tgz /srv/shop",
        ] {
            assert!(sudo("www-data", command).is_empty(), "{command}");
        }
    }

    #[test]
    fn made_up_log_entries_are_shown_once_per_name() {
        let entry = |second: u32, user: u32| {
            format!(
                r#"{{"__REALTIME_TIMESTAMP":"17731368{second:02}000000","_HOSTNAME":"web","SYSLOG_IDENTIFIER":"sshd","_UID":"{user}","MESSAGE":"Accepted password for alice from 9.9.9.9 port 1 ssh2"}}"#
            )
        };
        assert_eq!(rules(&[entry(1, 33), entry(5, 33)]), ["forged_log_entry"]);
        assert!(rules(&[entry(1, 0), entry(5, 0)]).is_empty());
    }

    #[test]
    fn ordinary_admin_work_is_quiet() {
        let lines = [
            "Mar 10 09:00:00 web sshd[8]: Accepted publickey for alice from 10.0.0.4 port 1 ssh2".to_string(),
            "Mar 10 09:01:00 web sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update".into(),
        ];
        assert!(rules(&lines).is_empty());
    }
}
