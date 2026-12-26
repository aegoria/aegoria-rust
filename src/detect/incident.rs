// groups findings that belong to the same attack

use std::collections::{BTreeMap, HashMap};

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

use super::finding::{Finding, capped, list, stable_id, unique};
use super::mitre::tactic_rank;
use crate::core::telemetry_event::Severity;

// findings on one host further apart than this are treated as separate stories
fn max_gap() -> Duration {
    Duration::hours(2)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Incident {
    pub id: String,
    pub title: String,
    pub summary: String,
    pub severity: Severity,
    // 0 to 100, see risk_score.rs
    pub score: u32,
    pub hosts: Vec<String>,
    pub users: Vec<String>,
    pub source_ips: Vec<String>,
    // in kill chain order
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
    pub first_seen: DateTime<Utc>,
    pub last_seen: DateTime<Utc>,
    pub event_count: u32,
    // in time order
    pub finding_ids: Vec<String>,
    pub recommendations: Vec<String>,
    // many unrelated strangers guessing on one host in one day, none of whom got in
    #[serde(default)]
    pub background: bool,
}

// strangers guessing on the same host and day become one background incident from this many on
const BACKGROUND_FROM: usize = 3;
// background guessing is worth knowing about, never worth waking someone up for
const BACKGROUND_SCORE: u32 = 30;
const BACKGROUND_ADVICE: &str = "nothing shows that anyone got in. allowing only keys for ssh, and a rate limit such as fail2ban, keeps this noise away";

const WEB_ADVICE: &str =
    "every public website is asked for such things all day. nothing shows that any of it worked";
// a stranger who sends a website fewer strange requests than this is background, also when nobody else does
const FEW_REQUESTS: u32 = 5;

// from outside, with nothing that shows it worked
fn is_attempt(f: &Finding) -> bool {
    ["brute_force", "password_spraying", "slow_brute_force", "account_enumeration"]
        .contains(&f.rule.as_str())
        || is_web_attempt(f)
}

fn is_web_attempt(f: &Finding) -> bool {
    ["web_scan", "web_attack_refused"].contains(&f.rule.as_str())
}

// findings that belong together have the same number. two are related when they overlap in time and
// share a source address or a host. a host on the internet is always being guessed at by strangers
// who have nothing to do with each other, so for mere attempts the host is not enough.
// users are left out on purpose: "root" exists everywhere and would merge unrelated hosts
fn stories(findings: &[Finding]) -> Vec<usize> {
    fn root(parent: &mut [usize], mut i: usize) -> usize {
        while parent[i] != i {
            parent[i] = parent[parent[i]];
            i = parent[i];
        }
        i
    }
    let mut parent: Vec<usize> = (0..findings.len()).collect();
    let mut in_order = parent.clone();
    in_order.sort_by_key(|i| findings[*i].first_seen);

    // of everything seen so far with the same address or host, the one that ended last. a finding
    // related to any of them is related to that one, so there is no need to compare every pair.
    // with twenty thousand made up names in a log that took seconds, again for every live batch
    let mut latest: HashMap<(bool, &str), usize> = HashMap::new();
    for i in in_order {
        let finding = &findings[i];
        let address = finding.source_ip.iter().map(|ip| (true, ip.as_str()));
        let hosts = finding.hosts.iter().filter(|_| !is_attempt(finding));
        for key in address.chain(hosts.map(|host| (false, host.as_str()))) {
            let last = latest.entry(key).or_insert(i);
            if finding.first_seen - findings[*last].last_seen <= max_gap() {
                let (a, b) = (root(&mut parent, i), root(&mut parent, *last));
                parent[a.max(b)] = a.min(b);
            }
            if finding.last_seen > findings[*last].last_seen {
                *last = i;
            }
        }
    }
    (0..findings.len()).map(|i| root(&mut parent, i)).collect()
}

pub fn group(findings: &[Finding]) -> Vec<Incident> {
    let mut groups: Vec<Vec<&Finding>> = vec![Vec::new(); findings.len()];
    for (finding, story) in findings.iter().zip(stories(findings)) {
        groups[story].push(finding);
    }
    // an internet facing host is guessed at all day long. one incident per stranger would bury the
    // attacks that matter, so strangers who never got anywhere are put together per host and day
    let mut crowds: BTreeMap<(&str, String, bool), Vec<&Vec<&Finding>>> = BTreeMap::new();
    let mut incidents: Vec<Incident> = Vec::new();
    for group in groups.iter().filter(|g| !g.is_empty()) {
        if group.iter().all(|f| is_attempt(f)) && group[0].source_ip.is_some() {
            let host = group[0].hosts.first().map_or("", String::as_str);
            let day = group.iter().map(|f| f.first_seen).min().unwrap_or_default();
            let day = day.format("%Y-%m-%d").to_string();
            let only_web = group.iter().all(|f| is_web_attempt(f));
            crowds.entry((host, day, only_web)).or_default().push(group);
        } else {
            incidents.push(build(group));
        }
    }
    for ((host, day, only_web), mut crowd) in crowds {
        if crowd.len() < BACKGROUND_FROM {
            let is_little = |g: &&Vec<&Finding>| only_web && total(g) < FEW_REQUESTS;
            let (little, rest) = crowd.into_iter().partition(is_little);
            crowd = little;
            // too few to be background, but still nobody got in: never more than medium
            incidents.extend(rest.into_iter().map(|g: &Vec<&Finding>| {
                let mut incident = build(g);
                incident.severity = incident.severity.min(Severity::Medium);
                incident
            }));
        }
        if !crowd.is_empty() {
            incidents.push(background(host, &day, only_web, &crowd));
        }
    }
    incidents.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.first_seen.cmp(&b.first_seen)));
    incidents
}

// how many log entries are behind them
fn total(findings: &[&Finding]) -> u32 {
    capped(findings.iter().map(|f| f.count))
}

fn build(findings: &[&Finding]) -> Incident {
    let mut ordered = findings.to_vec();
    ordered.sort_by(|a, b| a.first_seen.cmp(&b.first_seen).then_with(|| a.id.cmp(&b.id)));
    let first = ordered[0];

    let hosts = unique(ordered.iter().flat_map(|f| f.hosts.iter().map(String::as_str)));
    let source_ips = unique(ordered.iter().filter_map(|f| f.source_ip.as_deref()));
    let mut tactics = unique(ordered.iter().map(|f| f.tactic.as_str()));
    tactics.sort_by_key(|t| tactic_rank(t));
    let mut recommendations: Vec<String> = Vec::new();
    // most urgent advice first
    let mut by_severity = ordered.clone();
    by_severity.sort_by_key(|f| std::cmp::Reverse(f.severity));
    for finding in &by_severity {
        if !recommendations.contains(&finding.recommendation) {
            recommendations.push(finding.recommendation.clone());
        }
    }

    // who and when it started. later findings extend the incident without renaming it
    let subject =
        first.source_ip.as_deref().or(first.hosts.first().map(String::as_str)).unwrap_or_default();
    Incident {
        id: stable_id(&["incident", subject, &first.first_seen.to_rfc3339()]),
        title: title(&ordered, &hosts, &source_ips),
        summary: summary(&ordered),
        severity: by_severity[0].severity,
        score: crate::core::risk_score::score(ordered.iter().copied()),
        users: unique(ordered.iter().flat_map(|f| f.users.iter().map(String::as_str))),
        techniques: unique(ordered.iter().map(|f| f.technique.as_str())),
        first_seen: first.first_seen,
        last_seen: ordered.iter().map(|f| f.last_seen).max().unwrap_or(first.last_seen),
        event_count: total(&ordered),
        finding_ids: ordered.iter().map(|f| f.id.clone()).collect(),
        hosts,
        source_ips,
        tactics,
        recommendations,
        background: false,
    }
}

fn background(host: &str, day: &str, only_web: bool, crowd: &[&Vec<&Finding>]) -> Incident {
    let findings: Vec<&Finding> = crowd.iter().flat_map(|g| g.iter().copied()).collect();
    let mut incident = build(&findings);
    let addresses = match incident.source_ips.len() {
        1 => "1 address".into(),
        n => format!("{n} addresses"),
    };
    let time = format!(
        "between {} and {} utc",
        incident.first_seen.format("%H:%M"),
        incident.last_seen.format("%H:%M")
    );
    if only_web {
        incident.id = stable_id(&["background web", host, day]);
        incident.title =
            format!("background scans of the website on {host}: {addresses}, nothing found");
        incident.summary = format!(
            "{addresses} asked {} times {time} for pages that do not exist, or tried known holes. \
             nothing was given away.",
            incident.event_count
        );
        incident.recommendations.insert(0, WEB_ADVICE.into());
    } else {
        let guesses: Vec<&Finding> = findings.into_iter().filter(|f| !is_web_attempt(f)).collect();
        incident.id = stable_id(&["background", host, day]);
        incident.title = format!("background guessing on {host}: {addresses}, nobody got in");
        incident.summary = format!(
            "{addresses} tried to log in {} times {time}, with {} account names. \
             none of them got in.",
            total(&guesses),
            incident.users.len()
        );
        incident.recommendations.insert(0, BACKGROUND_ADVICE.into());
    }
    incident.severity = incident.severity.min(Severity::Medium);
    incident.score = incident.score.min(BACKGROUND_SCORE);
    incident.background = true;
    incident
}

fn title(findings: &[&Finding], hosts: &[String], ips: &[String]) -> String {
    if findings.len() == 1 {
        return findings[0].title.clone();
    }
    let has = |rule: &str| findings.iter().any(|f| f.rule == rule);
    let through_web = has("web_shell") || has("web_account_commands");
    let kind = if has("escalation_after_suspicious_login")
        || through_web && has("service_account_switch")
    {
        "host takeover"
    } else if through_web {
        "web server compromise"
    } else if has("login_after_brute_force") || has("login_from_listed_address") {
        "account compromise"
    } else if has("escalation_by_targeted_account") {
        "possible account compromise"
    } else if has("web_attack_answered") {
        "possible web server compromise"
    } else if findings
        .iter()
        .all(|f| ["reconnaissance", "credential access"].contains(&f.tactic.as_str()))
    {
        "attempted break in"
    } else {
        "suspicious activity"
    };
    let from = if ips.is_empty() { String::new() } else { format!(" from {}", list(ips)) };
    format!("{kind} on {}{from}", list(hosts))
}

// the attack told in order, one sentence per step
fn summary(findings: &[&Finding]) -> String {
    const STEPS: usize = 8;
    let mut out: Vec<String> = findings
        .iter()
        .take(STEPS)
        .map(|f| format!("{} {}.", f.first_seen.format("%H:%M"), f.title))
        .collect();
    if findings.len() > STEPS {
        out.push(format!("{} more steps followed.", findings.len() - STEPS));
    }
    out.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::parse_lines;

    fn incidents(lines: &[String]) -> Vec<Incident> {
        let mut events = parse_lines(lines.iter().map(String::as_str), "t");
        // access logs do not say which machine wrote them
        for event in events.iter_mut().filter(|e| e.hostname.is_empty()) {
            event.hostname = "web".into();
        }
        group(&super::super::detect(&events))
    }

    fn get(minute: u32, ip: &str, target: &str, status: u16) -> String {
        format!(
            r#"{ip} - - [10/Mar/2026:10:{minute:02}:00 +0000] "GET {target} HTTP/1.1" {status} 54 "-" "Mozilla/5.0""#
        )
    }

    fn burst(host: &str, hour: u32, ip: &str) -> Vec<String> {
        (0..6)
            .map(|s| format!("Mar 10 {hour:02}:00:0{s} {host} sshd[{s}]: Failed password for root from {ip} port 1 ssh2"))
            .collect()
    }

    #[test]
    fn one_attack_becomes_one_incident() {
        let mut lines = burst("web", 10, "9.9.9.9");
        lines.push(
            "Mar 10 10:05:00 web sshd[8]: Accepted password for root from 9.9.9.9 port 1 ssh2"
                .into(),
        );
        lines.push("Mar 10 10:06:00 web sudo: root : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat /etc/shadow".into());
        lines.push("Mar 10 10:20:00 web nmap[9]: Starting Nmap scan".into());
        let found = incidents(&lines);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].finding_ids.len(), 5);
        assert_eq!(found[0].severity, Severity::Critical);
        assert!(found[0].title.starts_with("host takeover on web"));
        // kill chain order, not alphabetical
        assert_eq!(
            found[0].tactics,
            ["initial access", "privilege escalation", "credential access", "discovery"]
        );
    }

    #[test]
    fn unrelated_attacks_stay_apart() {
        let mut lines = burst("web", 2, "9.9.9.9");
        lines.extend(burst("db", 2, "8.8.4.4"));
        lines.extend(burst("web", 20, "7.7.7.7"));
        assert_eq!(incidents(&lines).len(), 3);
    }

    #[test]
    fn one_source_hitting_two_hosts_is_one_incident() {
        let mut lines = burst("web", 2, "9.9.9.9");
        lines.extend(burst("db", 3, "9.9.9.9"));
        let found = incidents(&lines);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].hosts, ["db", "web"]);
    }

    #[test]
    fn strangers_guessing_at_the_same_time_stay_apart() {
        let mut lines = burst("web", 10, "9.9.9.9");
        lines.extend(burst("web", 10, "7.7.7.7"));
        lines.push("Mar 10 10:20:00 web nmap[9]: Starting Nmap scan".into());
        let found = incidents(&lines);
        assert_eq!(found.len(), 3);
        // a stranger who only guessed is never more than medium, however hard they tried
        for stranger in found.iter().filter(|i| !i.source_ips.is_empty()) {
            assert!(stranger.severity <= Severity::Medium, "{}", stranger.title);
        }
    }

    #[test]
    fn a_crowd_of_strangers_is_background() {
        let mut lines = Vec::new();
        for ip in ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4"] {
            lines.extend(burst("web", 10, ip));
        }
        // one of them gets in, and stays an incident of its own
        lines.push(
            "Mar 10 10:05:00 web sshd[8]: Accepted password for root from 4.4.4.4 port 1 ssh2"
                .into(),
        );
        let found = incidents(&lines);
        assert_eq!(found.len(), 2);
        assert!(!found[0].background && found[0].title.starts_with("account compromise"));
        assert!(found[1].background);
        assert_eq!(found[1].source_ips.len(), 3);
        assert!(found[1].score <= BACKGROUND_SCORE);
        assert_eq!(found[1].severity, Severity::Medium);
    }

    #[test]
    fn a_crowd_at_the_website_is_background_of_its_own() {
        let strangers = ["1.1.1.1", "2.2.2.2", "3.3.3.3"];
        let mut lines: Vec<String> =
            strangers.iter().map(|ip| get(1, ip, "/.git/config", 404)).collect();
        for ip in ["4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7"] {
            lines.extend(burst("web", 10, ip));
        }
        let found = incidents(&lines);
        let titles: Vec<&str> = found.iter().map(|i| i.title.as_str()).collect();
        assert!(titles.contains(&"background guessing on web: 4 addresses, nobody got in"));
        assert!(
            titles.contains(&"background scans of the website on web: 3 addresses, nothing found")
        );
        assert!(found.len() == 2 && found[0].id != found[1].id);
        assert!(found.iter().all(|i| i.background && i.severity == Severity::Medium));
    }

    #[test]
    fn a_single_stranger_at_the_website_counts_when_there_is_more_than_a_try() {
        let tries = |n: u32, status| -> Vec<Incident> {
            incidents(
                &(0..n).map(|i| get(i, "1.1.1.1", "/.git/config", status)).collect::<Vec<_>>(),
            )
        };
        let little = tries(FEW_REQUESTS - 1, 404);
        assert_eq!(
            little[0].title,
            "background scans of the website on web: 1 address, nothing found"
        );
        let more = tries(FEW_REQUESTS, 404);
        assert!(!more[0].background && more[0].severity == Severity::Medium);
        let answered = tries(1, 200);
        assert!(!answered[0].background && answered[0].severity == Severity::High);
    }

    #[test]
    fn a_web_attack_is_named_after_how_far_it_got() {
        let title = |lines: &[String]| {
            let found = incidents(lines);
            assert_eq!(found.len(), 1);
            found[0].title.clone()
        };
        let mut lines =
            vec![get(1, "9.9.9.9", "/.git/config", 404), get(2, "9.9.9.9", "/.env", 200)];
        assert_eq!(title(&lines), "possible web server compromise on web from 9.9.9.9");
        lines.push(get(5, "9.9.9.9", "/a.php?cmd=id", 200));
        assert_eq!(title(&lines), "web server compromise on web from 9.9.9.9");
        lines.push("Mar 10 10:09:00 web su[7]: (to alice) www-data on pts/1".into());
        assert_eq!(title(&lines), "host takeover on web from 9.9.9.9");
    }

    #[test]
    fn grouping_is_the_same_as_comparing_every_pair() {
        fn related(a: &Finding, b: &Finding) -> bool {
            let (early, late) = if a.first_seen <= b.first_seen { (a, b) } else { (b, a) };
            late.first_seen - early.last_seen <= max_gap()
                && (a.source_ip.is_some() && a.source_ip == b.source_ip
                    || !is_attempt(a)
                        && !is_attempt(b)
                        && a.hosts.iter().any(|h| b.hosts.contains(h)))
        }
        let template = super::super::detect(&parse_lines(
            burst("web", 10, "9.9.9.9").iter().map(String::as_str),
            "t",
        ));
        // numbers that look random but are the same on every run
        let mut state = 1u64;
        let mut pick = |n: u64| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) % n
        };
        for _ in 0..50 {
            let findings: Vec<Finding> = (0..30)
                .map(|_| {
                    let start = template[0].first_seen + Duration::minutes(pick(1500) as i64);
                    Finding {
                        rule: ["brute_force", "offensive_tool"][pick(2) as usize].into(),
                        source_ip: Some(pick(8).to_string()).filter(|ip| ip != "0"),
                        hosts: (0..1 + pick(2)).map(|_| pick(9).to_string()).collect(),
                        first_seen: start,
                        last_seen: start + Duration::minutes(pick(300) as i64),
                        ..template[0].clone()
                    }
                })
                .collect();
            let mut expected: Vec<usize> = (0..findings.len()).collect();
            loop {
                let before = expected.clone();
                for (i, a) in findings.iter().enumerate() {
                    for (j, b) in findings.iter().enumerate() {
                        if related(a, b) {
                            expected[i] = expected[i].min(expected[j]);
                        }
                    }
                }
                if before == expected {
                    break;
                }
            }
            assert_eq!(stories(&findings), expected);
        }
    }

    #[test]
    fn ids_survive_a_growing_attack() {
        let mut lines = burst("web", 10, "9.9.9.9");
        let before = incidents(&lines);
        lines.push(
            "Mar 10 10:02:00 web sshd[7]: Failed password for root from 9.9.9.9 port 1 ssh2".into(),
        );
        lines.push(
            "Mar 10 10:05:00 web sshd[8]: Accepted password for root from 9.9.9.9 port 1 ssh2"
                .into(),
        );
        let after = incidents(&lines);
        assert_eq!(before[0].id, after[0].id);
        assert!(after[0].score > before[0].score);
    }
}
