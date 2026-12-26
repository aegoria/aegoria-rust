// the one path from log lines to a report, shared by the api, the command line and streaming

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::path::PathBuf;
use std::time::Instant;

use chrono::{Datelike, Duration, Month};
use uuid::Uuid;

use crate::analyzer::Analyzer;
use crate::analyzer::behavior_engine::BehaviorEngine;
use crate::collector::hosts::Hosts;
use crate::core::log_source::LogSource;
use crate::core::telemetry_event::{EventType, Severity, TelemetryEvent};
use crate::detect::finding::Finding;
use crate::parser::access::parse_access;
use crate::parser::audit::{AuditParser, is_audit};
use crate::parser::auth_parser::AuthParser;
use crate::parser::header::{Header, parse_header, strip_priority};
use crate::parser::journal::{Entry, read_journal};
use crate::parser::log_parser::LogParser;
use crate::reports::recommendation_engine::RecommendationEngine;
use crate::reports::report_builder::SecurityReport;
use crate::risk::scoring_engine::ScoringEngine;
use crate::threat_intel::intel_engine::IntelEngine;

// how the message of a forged entry begins. the name and the text it came with follow
pub(crate) const FORGED: &str = "claims to be ";

// parses the lines of one source, whatever format each has. event ids are derived from the line itself, so
// scanning the same log twice gives the same ids and downstream storage can skip what it already has
pub struct LineParser {
    device_id: String,
    auth: AuthParser,
    generic: LogParser,
    audit: AuditParser,
    // identical lines within one second are separate events and need separate ids
    seen: HashMap<Uuid, u32>,
}

impl LineParser {
    pub fn new(device_id: &str) -> Self {
        Self {
            device_id: device_id.into(),
            auth: AuthParser::new(device_id.into()),
            generic: LogParser::new(device_id.into()),
            audit: AuditParser::new(device_id.into()),
            seen: HashMap::new(),
        }
    }

    // auditd writes several lines for one event, which comes back with the last of them
    pub fn parse(&mut self, line: &str) -> Option<TelemetryEvent> {
        let line = line.trim();
        let event = if line.starts_with('{') {
            read_journal(line).and_then(|entry| self.journal(&entry))
        } else if is_audit(line) {
            self.audit.add("", line)
        } else if let Ok(header) = parse_header(line) {
            self.syslog(&header, line)
        } else {
            parse_access(line, &self.device_id)
        };
        event.map(|event| self.with_id(event))
    }

    // at the end of a file, what still waits for another line
    pub fn finish(&mut self) -> Vec<TelemetryEvent> {
        let open = self.audit.finish();
        open.into_iter().map(|event| self.with_id(event)).collect()
    }

    fn syslog(&mut self, header: &Header, line: &str) -> Option<TelemetryEvent> {
        // web servers and auditd can send their logs to syslog
        if is_audit(header.message) {
            return self.audit.add(header.hostname, header.message);
        }
        if let Some(mut event) = parse_access(header.message, &self.device_id) {
            event.hostname = header.hostname.into();
            event.process_name = Some(header.process.into());
            event.process_id = header.pid;
            event.raw_log = line.into();
            return Some(event);
        }
        Some(self.auth.read(header, line).unwrap_or_else(|| self.generic.read(header, line)))
    }

    fn journal(&mut self, entry: &Entry) -> Option<TelemetryEvent> {
        let shown = entry.to_string();
        // the records of auditd are put together, so one that somebody made up must not get between them
        let is_record = is_audit(&entry.message);
        if !is_record || entry.is_from_root() {
            let event = self.syslog(&entry.header(), &shown);
            if is_record || event.as_ref().is_some_and(|event| entry.vouches_for(event)) {
                return event;
            }
        }
        // worth showing, but no login, no command and no address
        let mut event = TelemetryEvent::new(
            self.device_id.clone(),
            entry.hostname.clone(),
            entry.timestamp,
            EventType::SystemEvent,
            LogSource::Syslog,
            Severity::Info,
            shown,
        );
        event.process_id = entry.pid;
        event.is_forged = entry.is_forged();
        if event.is_forged {
            event.severity = Severity::Medium;
            event.process_name = entry.writer().map(String::from);
            event.message = format!("{FORGED}{}: {}", entry.name, entry.message);
        } else {
            event.process_name = Some(entry.name.clone());
            event.message = entry.message.clone();
        }
        Some(event)
    }

    fn with_id(&mut self, mut event: TelemetryEvent) -> TelemetryEvent {
        let base = Uuid::new_v5(&Uuid::NAMESPACE_OID, event.raw_log.as_bytes());
        let repeat = self.seen.entry(base).or_default();
        event.id = match *repeat {
            0 => base,
            n => Uuid::new_v5(&base, &n.to_be_bytes()),
        };
        *repeat += 1;
        event.make_safe();
        event
    }

    // forget old lines, for long running streams
    pub fn retain(&mut self, live: &HashSet<Uuid>) {
        self.seen.retain(|id, _| live.contains(id));
    }
}

pub fn parse_lines<'a>(
    lines: impl Iterator<Item = &'a str>,
    device_id: &str,
) -> Vec<TelemetryEvent> {
    let mut parser = LineParser::new(device_id);
    let mut events: Vec<_> = lines.filter_map(|line| parser.parse(line)).collect();
    events.extend(parser.finish());
    settle_years(&mut events);
    events
}

// only classic syslog starts with the month and leaves the year out
fn has_year(raw: &str) -> bool {
    let first = strip_priority(raw).split(' ').next().unwrap_or_default();
    first.parse::<Month>().is_err()
}

// for an archived log whose year is known: moves the lines without a year so the newest is in it
pub fn set_year(events: &mut [TelemetryEvent], year: i32) {
    let Some(newest) = events.iter().filter(|e| !has_year(&e.raw_log)).map(|e| e.timestamp).max()
    else {
        return;
    };
    let shift = year - newest.year();
    for event in events.iter_mut().filter(|e| !has_year(&e.raw_log)) {
        if let Some(moved) = event.timestamp.with_year(event.timestamp.year() + shift) {
            event.timestamp = moved;
        }
    }
}

// classic syslog lines carry no year, so each is placed in the past year on its own. in an old log
// that tears the file apart: read on dec 14, dec 12 is this year and dec 15 the last. lines are
// written in order, so none can be a year ahead of the one after it
fn settle_years(events: &mut [TelemetryEvent]) {
    for i in (1..events.len()).rev() {
        let next = events[i].timestamp;
        let event = &mut events[i - 1];
        // half a year, so that a clock set back a little does not count
        while !has_year(&event.raw_log) && event.timestamp - next > Duration::days(180) {
            let Some(earlier) = event.timestamp.with_year(event.timestamp.year() - 1) else {
                break;
            };
            event.timestamp = earlier;
        }
    }
}

// many systems write auth lines to both syslog and auth.log, and journald has everything once more. a login that
// counts twice makes an attack out of three typos, so what one source has already is left out of the others.
// the same entry can be in one source several times, as often as it happened
#[derive(Default)]
pub struct Sources {
    hasher: RandomState,
    // both by entry: how often it was kept, and how often each source had it
    kept: HashMap<u64, u32>,
    seen: HashMap<(u64, usize), u32>,
}

impl Sources {
    // adds what is new in a batch of events with the number of their source, and says whether there was anything
    pub fn add(
        &mut self,
        events: &mut Vec<TelemetryEvent>,
        batch: impl IntoIterator<Item = (usize, TelemetryEvent)>,
    ) -> bool {
        let before = events.len();
        let mut exposed: HashMap<u64, Vec<TelemetryEvent>> = HashMap::new();
        for (source, event) in batch {
            let entry = self.entry(&event);
            let seen = self.seen.entry((entry, source)).or_default();
            *seen += 1;
            let kept = self.kept.entry(entry).or_default();
            if *seen > *kept {
                *kept = *seen;
                events.push(event);
            } else if event.is_forged {
                exposed.entry(entry).or_default().push(event);
            }
        }
        let is_new = events.len() > before || !exposed.is_empty();
        // a syslog file had these first, and took them at their word
        if !exposed.is_empty() {
            for event in events.iter_mut().rev().filter(|event| !event.is_forged) {
                if let Some(forged) = exposed.get_mut(&self.entry(event)).and_then(Vec::pop) {
                    *event = forged;
                }
            }
        }
        is_new
    }

    // forget all others, for long running streams
    pub fn retain(&mut self, live: &[TelemetryEvent]) {
        let live: HashSet<u64> = live.iter().map(|event| self.entry(event)).collect();
        self.kept.retain(|entry, _| live.contains(entry));
        self.seen.retain(|(entry, _), _| live.contains(entry));
    }

    // syslog files round the time to a second, and not all of them have the number of the process
    fn entry(&self, e: &TelemetryEvent) -> u64 {
        if [LogSource::WebServer, LogSource::Audit].contains(&e.source) {
            return self.hasher.hash_one(e.id);
        }
        // there, a forged entry stands under the name it took
        let taken = || e.message.strip_prefix(FORGED)?.split_once(": ");
        let (process, message) = match e.is_forged.then(taken).flatten() {
            Some((name, message)) => (Some(name), message),
            None => (e.process_name.as_deref(), e.message.as_str()),
        };
        self.hasher.hash_one((e.timestamp.timestamp(), e.hostname.as_str(), process, message))
    }
}

// everything in the order it happened, with every entry once. host is for logs that name none
pub fn merge(
    mut sources: Vec<(PathBuf, Vec<TelemetryEvent>)>,
    host: Option<&str>,
) -> Vec<TelemetryEvent> {
    let mut hosts = Hosts::new(host);
    for (path, events) in &sources {
        hosts.learn(path, events);
    }
    for (path, events) in &mut sources {
        if events.iter().any(|e| e.hostname.is_empty()) {
            let host = hosts.of(path);
            let nameless = events.iter_mut().filter(|e| e.hostname.is_empty());
            nameless.for_each(|e| e.hostname.clone_from(&host));
        }
    }
    let numbered = sources
        .into_iter()
        .enumerate()
        .flat_map(|(source, (_, events))| events.into_iter().map(move |event| (source, event)));
    let mut all = Vec::new();
    Sources::default().add(&mut all, numbered);
    all.sort_by_key(|e| e.timestamp);
    all
}

pub fn analyze(
    events: &mut [TelemetryEvent],
    intel: &IntelEngine,
    started: Instant,
) -> SecurityReport {
    analyze_again(events, Vec::new(), intel, started)
}

// before is what was found earlier, in a log that has grown since
pub fn analyze_again(
    events: &mut [TelemetryEvent],
    before: Vec<Finding>,
    intel: &IntelEngine,
    started: Instant,
) -> SecurityReport {
    intel.enrich_batch(events);
    let analysis = BehaviorEngine.analyze(events, before);
    let risk = ScoringEngine.score(&analysis);
    let recommendations = RecommendationEngine.generate(&analysis);
    SecurityReport::build_with_latency(
        &risk,
        &analysis,
        events,
        recommendations,
        started.elapsed().as_millis(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detect::detect;
    use serde_json::{Value, json};

    const LINE: &str =
        "Mar 10 10:00:00 web sshd[5]: Failed password for root from 9.9.9.9 port 22 ssh2";
    const LOGIN: &str = "Accepted password for root from 9.9.9.9 port 22 ssh2";

    // an entry in the journal, written by an ordinary user unless more says something else
    fn written(name: &str, message: &str, more: Value) -> TelemetryEvent {
        let mut entry = json!({
            "__REALTIME_TIMESTAMP": "1773136800500000", "_HOSTNAME": "web", "_TRANSPORT": "syslog",
            "_UID": "1000", "SYSLOG_IDENTIFIER": name, "SYSLOG_PID": "5", "MESSAGE": message,
        });
        for (field, value) in more.as_object().unwrap() {
            entry[field] = value.clone();
        }
        parse_lines([entry.to_string().as_str()].into_iter(), "t").remove(0)
    }

    #[test]
    fn ids_are_repeatable_but_unique() {
        let a = parse_lines([LINE, LINE].into_iter(), "t");
        let b = parse_lines([LINE, LINE].into_iter(), "t");
        assert_ne!(a[0].id, a[1].id);
        assert_eq!(a[0].id, b[0].id);
        assert_eq!(a[1].id, b[1].id);
    }

    #[test]
    fn an_old_log_stays_in_one_piece() {
        let day = |days: i64| {
            let t = chrono::Utc::now() + Duration::days(days);
            format!(
                "{} web sshd[5]: Failed password for root from 9.9.9.9 port 22 ssh2",
                t.format("%b %e 10:00:00")
            )
        };
        // the second line can only be from last year, so the first one is too
        let lines = [day(-3), day(5)];
        let events = parse_lines(lines.iter().map(String::as_str), "t");
        assert_eq!((events[1].timestamp - events[0].timestamp).num_days(), 8);
    }

    #[test]
    fn a_known_year_can_be_given() {
        let lines = [
            "Dec 30 10:00:00 web cron[1]: a",
            "Jan  2 10:00:00 web cron[1]: b",
            "2026-03-10T10:00:00Z web cron[1]: c",
        ];
        let mut events = parse_lines(lines.into_iter(), "t");
        set_year(&mut events, 2014);
        let years: Vec<i32> = events.iter().map(|e| e.timestamp.year()).collect();
        assert_eq!(years, [2013, 2014, 2026]);
        assert!(has_year("<34>1 2026-03-10T10:00:00Z web"));
        assert!(has_year("<34>2026-03-10T10:00:00Z web"));
        assert!(!has_year("<34>Mar 10 10:00:00 web") && !has_year("Mar 10 10:00:00 web"));
        // the name of a site can start like a month
        assert!(has_year("mar.example.org:80 9.9.9.9 - - ["));
    }

    #[test]
    fn an_entry_in_several_logs_counts_once() {
        let log = |lines: &[&str]| (PathBuf::new(), parse_lines(lines.iter().copied(), "t"));
        let second = parse_lines([LINE].into_iter(), "t")[0].timestamp.timestamp();
        let journal = |micros: u32| {
            let entry = json!({
                "__REALTIME_TIMESTAMP": format!("{second}{micros:06}"), "_HOSTNAME": "web",
                "_UID": "0", "_COMM": "sshd", "_PID": "5", "SYSLOG_IDENTIFIER": "sshd",
                "MESSAGE": "Failed password for root from 9.9.9.9 port 22 ssh2",
            });
            entry.to_string()
        };
        let (a, b) = (journal(200_000), journal(900_000));
        assert_eq!(merge(vec![log(&[LINE]), log(&[LINE]), log(&[&a])], None).len(), 1);
        // it happened twice in that second, and one of the files missed that
        assert_eq!(merge(vec![log(&[LINE]), log(&[&a, &b]), log(&[LINE, LINE])], None).len(), 2);
    }

    #[test]
    fn a_login_needs_sshd_and_root_behind_it() {
        for (name, program) in
            [("sshd", "sshd"), ("sshd", "sshd-session"), ("sshd-session", "sshd-session")]
        {
            let event = written(name, LOGIN, json!({ "_UID": "0", "_COMM": program }));
            assert!(event.is_successful_login(), "{name} {program}");
        }
        for (who, writer) in [
            (json!({ "_COMM": "logger", "_EXE": "/usr/bin/logger" }), Some("logger")),
            // a copy of it that was called sshd
            (json!({ "_COMM": "sshd", "_EXE": "/tmp/sshd" }), Some("/tmp/sshd")),
            // gone before journald could look
            (json!({}), None),
            // somebody who is root already
            (json!({ "_UID": "0", "_COMM": "logger" }), Some("logger")),
        ] {
            let event = written("sshd", LOGIN, who);
            assert!(!event.is_successful_login() && event.source_ip.is_none());
            assert_eq!(event.message, format!("claims to be sshd: {LOGIN}"));
            assert_eq!((event.severity, event.process_name.as_deref()), (Severity::Medium, writer));
        }
        // an export without the numbers leaves only the names to go by
        let cut = |program: &str| {
            written("sshd", LOGIN, json!({ "_UID": null, "_COMM": program })).is_successful_login()
        };
        assert!(cut("sshd") && !cut("logger"));
    }

    #[test]
    fn the_end_of_a_session_is_no_forgery() {
        // after the login, sshd goes on as the user
        let bye = "Disconnected from user alice 10.0.0.8 port 50000";
        let event = written("sshd", bye, json!({ "_COMM": "sshd", "_EXE": "/usr/sbin/sshd" }));
        assert_eq!((event.message.as_str(), event.process_name.as_deref()), (bye, Some("sshd")));
    }

    #[test]
    fn sudo_is_known_by_its_file() {
        let line = "alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id";
        let sudo = |file: &str| written("sudo", line, json!({ "_COMM": "sudo", "_EXE": file }));
        for file in ["/usr/bin/sudo", "/bin/sudo", "/nix/store/x-sudo-1.9/bin/sudo"] {
            assert_eq!(sudo(file).command.as_deref(), Some("/usr/bin/id"), "{file}");
        }
        for file in ["/tmp/sudo", "/home/alice/usr/bin/sudo", "/usr/bin/logger"] {
            assert!(sudo(file).is_forged && sudo(file).command.is_none(), "{file}");
        }
        assert!(written("sudo", line, json!({ "_COMM": "sudo" })).is_forged);
        assert!(!written("sudo", line, json!({ "_UID": "0" })).is_forged);
    }

    #[test]
    fn a_made_up_account_is_no_account() {
        let line = "new user: name=eve, UID=0, GID=0, home=/root, shell=/bin/bash, from=none";
        let useradd = |uid: &str, file: &str| {
            written("useradd", line, json!({ "_UID": uid, "_COMM": "useradd", "_EXE": file }))
        };
        let rules =
            |event| -> Vec<String> { detect(&[event]).into_iter().map(|f| f.rule).collect() };
        assert_eq!(rules(useradd("0", "/usr/sbin/useradd")), ["account_created"]);
        assert_eq!(rules(useradd("1000", "/tmp/useradd")), ["forged_log_entry"]);
    }

    #[test]
    fn nobody_can_make_a_stranger_look_like_an_attacker() {
        let failure = "pam_unix(app:auth): authentication failure; logname= uid=0 euid=0 tty= ruser= rhost=9.9.9.9 user=root";
        let packet = "[UFW BLOCK] IN=eth0 OUT= SRC=9.9.9.9 DST=10.0.0.1 PROTO=TCP SPT=4000 DPT=22";
        let request = r#"9.9.9.9 - - [10/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5"#;
        let user = json!({ "_COMM": "logger" });
        let root = json!({ "_UID": "0" });
        let kernel = json!({ "_UID": null, "_TRANSPORT": "kernel" });
        let nginx = json!({ "_UID": "33", "_COMM": "nginx", "_EXE": "/usr/sbin/nginx" });
        let container = json!({ "_UID": "0", "_COMM": "conmon", "CONTAINER_ID": "5f0c" });
        for (name, message, who, is_believed) in [
            ("app", failure, &root, true),
            ("app", failure, &user, false),
            ("app", failure, &container, false),
            ("ulogd", packet, &root, true),
            ("ulogd", packet, &user, false),
            ("kernel", packet, &kernel, true),
            ("kernel", packet, &user, false),
            ("nginx", request, &nginx, true),
            ("nginx", request, &container, true),
            ("nginx", request, &user, false),
        ] {
            let event = written(name, message, who.clone());
            assert_eq!(event.source_ip.is_some(), is_believed, "{name} {who}");
            assert!(event.message.ends_with(message) || is_believed);
        }
    }

    #[test]
    fn a_program_can_only_speak_for_itself() {
        let container = json!({ "_UID": "0", "_COMM": "conmon", "CONTAINER_ID": "5f0c" });
        for who in [container, json!({ "_UID": "0" }), json!({})] {
            let login = written("shop", LOGIN, who.clone());
            assert!(!login.is_successful_login() && !login.is_forged, "{who}");
            assert!(written("shop", "(root) CMD (id)", who).command.is_none());
        }
        for (name, program) in [("CRON", "cron"), ("CROND", "crond")] {
            let job = written(name, "(root) CMD (id)", json!({ "_UID": "0", "_COMM": program }));
            assert_eq!(job.command.as_deref(), Some("id"));
        }
        let record = r#"type=EXECVE msg=audit(1773136800.123:9): argc=1 a0="id""#;
        let started = |uid: &str| written("audispd", record, json!({ "_UID": uid })).command;
        assert_eq!((started("0").as_deref(), started("1000")), (Some("id"), None));
    }

    #[test]
    fn the_journal_knows_better_than_a_syslog_file() {
        let made_up = written("sshd", LOGIN, json!({ "_COMM": "logger" }));
        let line = format!("2026-03-10T10:00:00Z web sshd[5]: {LOGIN}");
        let copy = || parse_lines([line.as_str()].into_iter(), "t").remove(0);
        assert!(copy().is_successful_login());
        for batch in
            [vec![(0, copy()), (1, made_up.clone())], vec![(1, made_up.clone()), (0, copy())]]
        {
            let mut events = Vec::new();
            assert!(Sources::default().add(&mut events, batch));
            assert!(events.len() == 1 && events[0].is_forged);
        }
        // and nobody can hide a real login behind a copy of it
        let real = written("sshd", LOGIN, json!({ "_UID": "0", "_COMM": "sshd" }));
        let mut events = Vec::new();
        let batch = vec![(0, copy()), (0, copy()), (1, real), (1, made_up)];
        Sources::default().add(&mut events, batch);
        let logins = events.iter().filter(|event| event.is_successful_login()).count();
        assert_eq!((logins, events.len()), (1, 2));
    }

    #[test]
    fn requests_belong_to_a_machine() {
        let request = r#"9.9.9.9 - - [10/Mar/2026:10:00:00 +0000] "GET / HTTP/1.1" 200 5 "-" "-""#;
        let logs = [("auth.log", LINE), ("nginx/access.log", request)]
            .map(|(path, line)| (path.into(), parse_lines([line].into_iter(), "t")));
        let events = merge(logs.into(), None);
        assert!(events.len() == 2 && events.iter().all(|e| e.hostname == "web"));
        // through syslog it comes with a name
        let sent = format!("Mar 10 10:00:00 shop nginx: {request}");
        let event = &parse_lines([sent.as_str()].into_iter(), "t")[0];
        assert_eq!((event.hostname.as_str(), event.event_type), ("shop", EventType::WebRequest));
        assert_eq!(event.raw_log, sent);
    }

    #[test]
    fn auditd_can_write_to_syslog() {
        let lines = [
            "Mar 10 10:00:00 web audispd: node=db type=SYSCALL msg=audit(1773136800.123:9): uid=33 comm=\"id\"",
            "Mar 10 10:00:00 web audispd: node=db type=EXECVE msg=audit(1773136800.123:9): argc=1 a0=\"id\"",
            "Mar 10 10:00:00 web audispd: node=db type=CWD msg=audit(1773136800.123:9): cwd=\"/\"",
            // an application may begin its messages in a similar way
            "Mar 10 10:00:00 web app[1]: type=order id=7",
        ];
        let [started, order] = parse_lines(lines.into_iter(), "t").try_into().unwrap();
        assert_eq!(started.command.as_deref(), Some("id"));
        // whoever writes to syslog could claim to be another machine
        assert_eq!(started.hostname, "web");
        assert_eq!(order.message, "type=order id=7");
    }
}
