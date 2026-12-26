// the log of auditd, /var/log/audit/audit.log. one event is written as several records with the same serial
// number: who did it (SYSCALL), what was started (EXECVE), from where (CWD), and more.
// only started programs are read. logins and sudo are in there as well, but sshd and sudo write those
// themselves, and an attempt that counts twice turns three typos into an attack

use std::collections::{BTreeMap, VecDeque};

use chrono::{DateTime, Duration, Utc};

use crate::collector::MAX_LINE;
use crate::core::log_source::LogSource;
use crate::core::telemetry_event::{EventType, Outcome, Severity, TelemetryEvent};
use crate::detect::is_telling;
use crate::utils::text::hex;

// records of different events mix when several processors write at once. auditd's own tools wait two seconds
const MAX_OPEN: usize = 64;
const PATIENCE: Duration = Duration::seconds(2);

// numbers of accounts that are the same on every system of a family, for logs that name none
const KNOWN_IDS: &[(&str, &str)] = &[("0", "root"), ("33", "www-data"), ("48", "apache")];
// how an account that never signed in is written
const UNSET: &[&str] = &["unset", "4294967295", "-1"];

#[derive(Default)]
pub struct AuditParser {
    device_id: String,
    open: VecDeque<Open>,
}

#[derive(Default)]
struct Open {
    node: String,
    // time and serial number, which all records of an event share
    stamp: String,
    timestamp: DateTime<Utc>,
    who: Option<String>,
    // by number, and by piece when one is too long for a record
    arguments: BTreeMap<(u32, u32), String>,
    // a record came that the kernel writes after these two
    ended: bool,
    raw: String,
}

struct Record<'a> {
    node: &'a str,
    stamp: &'a str,
    timestamp: DateTime<Utc>,
    kind: &'a str,
    fields: &'a str,
}

pub fn is_audit(line: &str) -> bool {
    (line.starts_with("type=") || line.starts_with("node=")) && line.contains(" msg=audit(")
}

impl AuditParser {
    pub fn new(device_id: String) -> Self {
        Self { device_id, open: VecDeque::new() }
    }

    // host is empty for a file, whose records can name one themselves. what comes back is an event that is
    // complete now, which does not have to be the one of this record
    pub fn add(&mut self, host: &str, line: &str) -> Option<TelemetryEvent> {
        let record = read(host, line)?;
        let same = |open: &Open| open.stamp == record.stamp && open.node == record.node;
        let known = self.open.iter().rposition(same);
        let at = match (record.kind, known) {
            (_, Some(at)) => at,
            ("SYSCALL" | "EXECVE", None) => {
                self.open.push_back(Open {
                    node: record.node.into(),
                    stamp: record.stamp.into(),
                    timestamp: record.timestamp,
                    ..Open::default()
                });
                self.open.len() - 1
            }
            _ => return None,
        };
        let open = &mut self.open[at];
        match record.kind {
            "SYSCALL" => open.who = Some(record.fields.into()),
            "EXECVE" => {
                add_arguments(&mut open.arguments, record.fields, 2 * MAX_LINE - open.raw.len())
            }
            _ => open.ended = true,
        }
        if ["SYSCALL", "EXECVE"].contains(&record.kind)
            && open.raw.len() + line.len() < 2 * MAX_LINE
        {
            open.raw += if open.raw.is_empty() { "" } else { " " };
            open.raw += line;
        }
        if open.ended && open.who.is_some() && !open.arguments.is_empty() {
            let open = self.open.remove(at)?;
            return self.finished(open);
        }
        let oldest = self.open.front()?;
        let is_late = oldest.node == record.node && record.timestamp - oldest.timestamp > PATIENCE;
        if is_late || self.open.len() > MAX_OPEN {
            let open = self.open.pop_front()?;
            return self.finished(open);
        }
        None
    }

    // what is still waiting for a record at the end of a file
    pub fn finish(&mut self) -> Vec<TelemetryEvent> {
        std::mem::take(&mut self.open).into_iter().filter_map(|open| self.finished(open)).collect()
    }

    // none for the other system calls, which start nothing
    fn finished(&self, open: Open) -> Option<TelemetryEvent> {
        let mut command = String::new();
        for ((_, piece), text) in &open.arguments {
            if *piece == 0 && !command.is_empty() {
                command.push(' ');
            }
            command.push_str(text);
        }
        if command.is_empty() {
            return None;
        }
        let mut event = TelemetryEvent::new(
            self.device_id.clone(),
            open.node,
            open.timestamp,
            EventType::ProcessExecution,
            LogSource::Audit,
            Severity::Info,
            open.raw,
        );
        // the log can start in the middle of an event. then nobody knows who it was
        let who = open.who.as_deref().unwrap_or_default();
        let runs_as = account(who, "UID=", "uid=");
        // sudo and su change who a program runs as, but not who signed in
        event.username = account(who, "AUID=", "auid=").or_else(|| runs_as.clone());
        event.privilege_level = runs_as;
        event.process_name = field(who, "comm=").map(text);
        event.process_id = field(who, "pid=").and_then(|pid| pid.parse().ok());
        event.file_path = field(who, "exe=").map(text);
        event.outcome = match field(who, "success=") {
            Some("yes") => Some(Outcome::Success),
            Some("no") => Some(Outcome::Failure),
            _ => None,
        };
        event.command = Some(command);
        // live mode soon forgets what is routine, and the programs a rule is about have to stay
        if is_telling(&event) {
            event.severity = Severity::Medium;
        }
        Some(event)
    }
}

// node=web-01 type=SYSCALL msg=audit(1773136800.123:4711): arch=c000003e syscall=59 ..
fn read<'a>(host: &'a str, line: &'a str) -> Option<Record<'a>> {
    let (node, rest) = match line.strip_prefix("node=") {
        Some(rest) => rest.split_once(' ')?,
        None => ("", line),
    };
    // whoever writes to syslog could claim to be another machine
    let node = if host.is_empty() { node } else { host };
    let (kind, rest) = rest.strip_prefix("type=")?.split_once(' ')?;
    let (stamp, fields) = rest.strip_prefix("msg=audit(")?.split_once("):")?;
    let (seconds, _serial) = stamp.split_once(':')?;
    let (seconds, millis) = seconds.split_once('.')?;
    let nanos = millis.parse::<u32>().ok()?.checked_mul(1_000_000)?;
    let timestamp = DateTime::from_timestamp(seconds.parse().ok()?, nanos)?;
    Some(Record { node, stamp, timestamp, kind, fields })
}

// values never hold spaces, the kernel writes text with odd characters as hex. the names of accounts
// come after a separator of their own
fn field<'a>(fields: &'a str, name: &str) -> Option<&'a str> {
    fields.split([' ', '\u{1d}']).find_map(|word| word.strip_prefix(name))
}

fn account(fields: &str, name: &str, number: &str) -> Option<String> {
    let known = |value: &&str| !UNSET.contains(value) && !value.starts_with("unknown");
    if let Some(name) = field(fields, name).map(|n| n.trim_matches('"')).filter(known) {
        return Some(name.into());
    }
    let id = field(fields, number).filter(known)?;
    let name = KNOWN_IDS.iter().find(|(known, _)| *known == id).map(|(_, name)| name.to_string());
    Some(name.unwrap_or_else(|| format!("uid {id}")))
}

// "ls" or 6C73
fn text(value: &str) -> String {
    if let Some(quoted) = value.strip_prefix('"') {
        return quoted.trim_end_matches('"').into();
    }
    let (pairs, rest) = value.as_bytes().as_chunks();
    let bytes: Option<Vec<u8>> = pairs.iter().map(|[high, low]| hex(*high, *low)).collect();
    match bytes {
        Some(bytes) if !bytes.is_empty() && rest.is_empty() => {
            String::from_utf8_lossy(&bytes).into_owned()
        }
        _ => value.into(),
    }
}

// argc=3 a0="sh" a1="-c" a2=6964. a very long one is spread over several records as a2[0]=.. a2[1]=..
fn add_arguments(arguments: &mut BTreeMap<(u32, u32), String>, fields: &str, room: usize) {
    let mut room = room;
    for word in fields.split(' ') {
        let Some((name, value)) = word.strip_prefix('a').and_then(|rest| rest.split_once('='))
        else {
            continue;
        };
        let (number, piece) = match name.split_once('[') {
            Some((number, piece)) => (number, piece.trim_end_matches(']')),
            None => (name, "0"),
        };
        let (Ok(number), Ok(piece)) = (number.parse(), piece.parse()) else { continue };
        if value.len() > room {
            return;
        }
        room -= value.len();
        arguments.insert((number, piece), text(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // what auditd writes for one started program. the first line ends with the names of the accounts, which
    // auditd adds by default since version 3
    fn records(serial: u32, who: &str, arguments: &str) -> [String; 4] {
        let stamp = format!("msg=audit(1773136800.123:{serial}):");
        [
            format!(
                "type=SYSCALL {stamp} arch=c000003e syscall=59 success=yes exit=0 a0=55d1 a1=55d2 items=2 ppid=812 pid=4711 {who}"
            ),
            format!("type=EXECVE {stamp} {arguments}"),
            format!("type=CWD {stamp} cwd=\"/var/www/html\""),
            format!("type=PROCTITLE {stamp} proctitle=7368002D63006964"),
        ]
    }

    const WEB: &str = "auid=4294967295 uid=33 gid=33 euid=33 tty=(none) ses=4294967295 comm=\"sh\" exe=\"/usr/bin/dash\" key=\"exec\"\u{1d}ARCH=x86_64 SYSCALL=execve AUID=\"unset\" UID=\"www-data\" GID=\"www-data\"";

    fn parse<'a>(lines: impl IntoIterator<Item = &'a String>) -> Vec<TelemetryEvent> {
        let mut parser = AuditParser::new("t".into());
        let mut events: Vec<_> =
            lines.into_iter().filter_map(|line| parser.add("", line)).collect();
        events.extend(parser.finish());
        events
    }

    fn commands(events: Vec<TelemetryEvent>) -> Vec<String> {
        events.into_iter().map(|e| format!("{} {}", e.hostname, e.command.unwrap())).collect()
    }

    #[test]
    fn records_become_one_event() {
        // the last argument is hex, because it has spaces in it
        let lines = records(9, WEB, "argc=3 a0=\"sh\" a1=\"-c\" a2=69643B20756E616D65202D61");
        let [event] = parse(&lines).try_into().unwrap();
        assert_eq!(event.command.as_deref(), Some("sh -c id; uname -a"));
        assert_eq!(event.username.as_deref(), Some("www-data"));
        assert_eq!(event.privilege_level.as_deref(), Some("www-data"));
        assert_eq!(event.process_name.as_deref(), Some("sh"));
        assert_eq!(event.file_path.as_deref(), Some("/usr/bin/dash"));
        assert_eq!(event.process_id, Some(4711));
        assert_eq!(event.outcome, Some(Outcome::Success));
        assert_eq!(event.timestamp.to_rfc3339(), "2026-03-10T10:00:00.123+00:00");
        assert_eq!((event.hostname.as_str(), event.source), ("", LogSource::Audit));

        let refused = lines.map(|line| format!("node=web-01 {}", line.replace("=yes", "=no")));
        let [event] = parse(&refused).try_into().unwrap();
        assert_eq!((event.hostname.as_str(), event.outcome), ("web-01", Some(Outcome::Failure)));
    }

    #[test]
    fn programs_a_rule_is_about_stand_out() {
        let severity = |arguments: &str| parse(&records(9, WEB, arguments))[0].severity;
        assert_eq!(severity("argc=2 a0=\"cat\" a1=\"/srv/list\""), Severity::Info);
        assert_eq!(severity("argc=2 a0=\"cat\" a1=\"/etc/shadow\""), Severity::Medium);
        assert_eq!(severity("argc=1 a0=\"/usr/bin/nmap\""), Severity::Medium);
        assert_eq!(severity("argc=1 a0=\"whoami\""), Severity::Medium);
    }

    #[test]
    fn whoever_signed_in_stays_responsible() {
        for (who, username, runs_as) in [
            ("auid=1000 uid=0 comm=\"id\"\u{1d}AUID=\"alice\" UID=\"root\"", "alice", "root"),
            ("auid=1000 uid=0 comm=\"id\"", "uid 1000", "root"),
            ("auid=4294967295 uid=48 comm=\"id\"", "apache", "apache"),
            (
                "auid=1207 uid=1207 comm=\"id\"\u{1d}AUID=\"unknown(1207)\" UID=\"unknown(1207)\"",
                "uid 1207",
                "uid 1207",
            ),
        ] {
            let [event] = parse(&records(9, who, "argc=1 a0=\"id\"")).try_into().unwrap();
            assert_eq!(event.username.as_deref(), Some(username), "{who}");
            assert_eq!(event.privilege_level.as_deref(), Some(runs_as), "{who}");
        }
    }

    #[test]
    fn records_find_each_other_in_any_order() {
        let lines = records(9, WEB, "argc=2 a0=\"id\" a1=\"-un\"");
        let expected = parse(&lines).remove(0);
        for order in [[0, 1, 2, 3], [1, 0, 2, 3], [3, 2, 1, 0], [2, 3, 0, 1], [1, 3, 2, 0]] {
            let [event] = parse(order.map(|i| &lines[i])).try_into().unwrap();
            assert_eq!(event.command, expected.command, "{order:?}");
            assert_eq!(event.username, expected.username, "{order:?}");
        }
        // two events, and records of both by turns
        let other = records(10, WEB, "argc=1 a0=\"ls\"");
        assert_eq!(
            commands(parse(lines.iter().zip(&other).flat_map(|(a, b)| [a, b]))),
            [" id -un", " ls"]
        );
        // every machine counts for itself, so two of them can use the same number at the same time
        let [web, db] = [("web", "id"), ("db", "ls")].map(|(node, command)| {
            records(9, WEB, &format!("argc=1 a0=\"{command}\""))
                .map(|line| format!("node={node} {line}"))
        });
        assert_eq!(
            commands(parse(web.iter().zip(&db).flat_map(|(a, b)| [a, b]))),
            ["web id", "db ls"]
        );
    }

    #[test]
    fn a_log_can_start_and_stop_anywhere() {
        let [who, command, cwd, title] =
            records(9, WEB, "argc=3 a0=\"sh\" a1=\"-c\" a2=69643B2069");
        // the first record is gone: what was run is known, but not by whom
        let [event] = parse([&command, &cwd, &title]).try_into().unwrap();
        assert_eq!((event.command.as_deref(), event.username), (Some("sh -c id; i"), None));
        // nothing after the command
        let [event] = parse([&who, &command]).try_into().unwrap();
        assert_eq!(event.username.as_deref(), Some("www-data"));
        // the last line is cut in the middle of a character, or of a word
        for (cut, rest) in [(3, "sh -c 69643B2"), (13, "sh -c")] {
            let short = command[..command.len() - cut].to_string();
            let [event] = parse([&who, &short]).try_into().unwrap();
            assert!(event.command.as_deref().unwrap().starts_with(rest), "{:?}", event.command);
        }
        // without a command it was another system call
        assert!(parse([&who, &cwd, &title]).is_empty());
    }

    #[test]
    fn nobody_waits_for_a_record_that_was_lost() {
        let [who, command, ..] = records(9, WEB, "argc=1 a0=\"id\"");
        let mut parser = AuditParser::new("t".into());
        assert!(parser.add("", &who).is_none() && parser.add("", &command).is_none());
        let later = |seconds: u32| {
            who.replace("1773136800.123:9", &format!("{}.123:10", 1773136800 + seconds))
        };
        assert!(parser.add("", &format!("node=db {}", later(60))).is_none(), "another clock");
        assert!(parser.add("", &later(1)).is_none());
        assert_eq!(parser.add("", &later(3)).unwrap().command.as_deref(), Some("id"));
    }

    #[test]
    fn long_commands_are_put_together() {
        let [who, first, ..] =
            records(9, WEB, "argc=4 a0=\"echo\" a1=\"-n\" a2_len=6 a2[0]=\"abc\" a2[1]=\"def\"");
        let [_, more, ..] = records(9, WEB, "a10=\"end\" a9=\"the\"");
        for lines in [[&who, &first, &more], [&more, &who, &first]] {
            assert_eq!(commands(parse(lines)), [" echo -n abcdef the end"]);
        }
        let mut endless = vec![who];
        endless.extend((0..50).map(|piece| {
            records(9, WEB, &format!("a0[{piece}]=\"{}\"", "x".repeat(30_000)))[1].clone()
        }));
        let [event] = parse(&endless).try_into().unwrap();
        assert!((60_000..=2 * MAX_LINE).contains(&event.command.unwrap().len()));
    }

    #[test]
    fn everything_else_is_left_out() {
        for line in [
            "",
            "type=",
            "node=web-01",
            "type=EXECVE msg=audit(",
            "type=EXECVE msg=audit(1773136800:9): argc=1 a0=\"id\"",
            "type=EXECVE msg=audit(99999999999999999.123:9): argc=1 a0=\"id\"",
            "type=EXECVE msg=audit(1773136800.99999999999:9): argc=1 a0=\"id\"",
            "type=EXECVE msg=audit(1773136800.123:9): argc=1 a=\"id\" ax=\"id\" a0 a99999999999=\"id\"",
            "type=USER_LOGIN msg=audit(1773136800.123:9): pid=1 uid=0 msg='op=login acct=\"root\" res=failed'",
        ] {
            assert!(parse([&line.to_string()]).is_empty(), "{line}");
        }
    }

    #[test]
    fn unfinished_events_do_not_pile_up() {
        let mut parser = AuditParser::new("t".into());
        let mut events = 0;
        for serial in 0..1_000 {
            for line in &records(serial, WEB, "argc=1 a0=\"id\"")[..2] {
                events += usize::from(parser.add("", line).is_some());
            }
            assert!(parser.open.len() <= MAX_OPEN);
        }
        assert_eq!(events + parser.finish().len(), 1_000);
    }
}
